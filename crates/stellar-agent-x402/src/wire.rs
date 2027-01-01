//! The x402 v2 messages, compatible with `@x402/stellar`.
//!
//! The headers carry JSON in standard base64 (RFC 4648), not in the URL-safe
//! alphabet.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use crate::X402Error;

/// Describes the resource that a payment pays for.
///
/// Payments built by this crate leave it out.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// URL of the protected resource.
    pub url: String,
    /// Human-readable description of the resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type of the resource content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Name of the service that offers the resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Category tags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// URL of a service icon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

/// What a server asks for: one element of `accepts[]` in its 402 answer.
///
/// The values are untrusted. [`crate::exact::validate_requirements`] checks
/// them before a payment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Payment scheme; only `"exact"` is supported.
    pub scheme: String,
    /// x402 network name: `"stellar:pubnet"` or `"stellar:testnet"`.
    pub network: String,
    /// C-strkey of the token contract.
    pub asset: String,
    /// Amount in the smallest units of the token, as a decimal string.
    pub amount: String,
    /// G-, C-, M- or W-strkey of the recipient.
    pub pay_to: String,
    /// Longest validity of the payment, in seconds.
    pub max_timeout_seconds: u32,
    /// Data of the scheme. `exact` needs `areFeesSponsored: true`. Unknown
    /// members are kept, because the payload returns the requirements to the
    /// server unchanged.
    #[serde(default)]
    pub extra: serde_json::Value,
}

/// The signed payment that the payer sends in the `PAYMENT-SIGNATURE` header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    /// Protocol version; this crate writes `2`.
    pub x402_version: u32,
    /// The resource of the 402 answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    /// The requirements that the payment meets.
    pub accepted: PaymentRequirements,
    /// The signed transaction.
    pub payload: ExactStellarPayloadV2,
    /// Protocol extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<serde_json::Value>,
}

/// The Stellar part of a [`PaymentPayload`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactStellarPayloadV2 {
    /// `TransactionEnvelope` XDR in base64. The payer's authorization entry in it
    /// is signed; the envelope is not, because the facilitator replaces its source.
    pub transaction: String,
}

/// The settlement result that a server returns in the `PAYMENT-RESPONSE` header.
///
/// It is the server's own statement and proves no settlement.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleResponse {
    /// Whether settlement succeeded.
    pub success: bool,
    /// Reason code of a failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    /// Human-readable failure message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Address of the payer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Transaction hash in hex, or an empty string without a transaction.
    pub transaction: String,
    /// x402 network name.
    pub network: String,
    /// Settled amount in the smallest units of the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// Protocol extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<serde_json::Value>,
    /// Data of the scheme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<serde_json::Value>,
}

/// Encodes a payment as the value of the `PAYMENT-SIGNATURE` header.
///
/// # Errors
///
/// Returns [`X402Error::TransactionBuildFailed`] when the JSON encoding fails.
pub fn encode_payment_signature(payload: &PaymentPayload) -> Result<String, X402Error> {
    let json_bytes =
        serde_json::to_vec(payload).map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("PaymentPayload JSON serialisation failed: {e}"),
        })?;
    Ok(BASE64_STANDARD.encode(&json_bytes))
}

/// Decodes one base64-encoded element of `accepts[]`.
///
/// The whole `PAYMENT-REQUIRED` answer of an x402 v2 server is refused: the
/// caller selects the element first.
///
/// # Errors
///
/// Returns [`X402Error::InvalidPaymentRequired`] when the base64 or the JSON
/// does not decode. The text never quotes the input.
pub fn decode_payment_required(header: &str) -> Result<PaymentRequirements, X402Error> {
    let bytes =
        BASE64_STANDARD
            .decode(header.trim())
            .map_err(|_| X402Error::InvalidPaymentRequired {
                detail: "PAYMENT-REQUIRED must be standard base64".to_owned(),
            })?;
    serde_json::from_slice(&bytes).map_err(|e| X402Error::InvalidPaymentRequired {
        detail: format!("the PAYMENT-REQUIRED payload {}", describe_json_error(&e)),
    })
}

/// Decodes the value of a `PAYMENT-RESPONSE` header.
///
/// # Errors
///
/// Returns [`X402Error::ReceiptParseFailed`] when the base64 or the JSON does
/// not decode. The text never quotes the input.
pub fn decode_payment_response(header: &str) -> Result<SettleResponse, X402Error> {
    let bytes =
        BASE64_STANDARD
            .decode(header.trim())
            .map_err(|_| X402Error::ReceiptParseFailed {
                detail: "PAYMENT-RESPONSE must be standard base64".to_owned(),
            })?;
    serde_json::from_slice(&bytes).map_err(|e| X402Error::ReceiptParseFailed {
        detail: format!("the PAYMENT-RESPONSE payload {}", describe_json_error(&e)),
    })
}

/// Describes a JSON error without the value that caused it; see
/// [`stellar_agent_core::redact::describe_json_error`].
#[must_use]
pub fn describe_json_error(error: &serde_json::Error) -> String {
    stellar_agent_core::redact::describe_json_error(error)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use super::*;

    fn sample_requirements() -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".to_owned(),
            network: "stellar:testnet".to_owned(),
            asset: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA".to_owned(),
            amount: "1000000".to_owned(),
            pay_to: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            max_timeout_seconds: 300,
            extra: serde_json::json!({ "areFeesSponsored": true }),
        }
    }

    fn sample_payload(req: PaymentRequirements) -> PaymentPayload {
        PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: req,
            payload: ExactStellarPayloadV2 {
                transaction: "AAAA".to_owned(),
            },
            extensions: None,
        }
    }

    // ── encode / decode round-trip ─────────────────────────────────────────────

    #[test]
    fn encode_payment_signature_round_trips() {
        let payload = sample_payload(sample_requirements());
        let encoded = encode_payment_signature(&payload).unwrap();
        // Must be valid standard base64
        let decoded_bytes = BASE64_STANDARD.decode(&encoded).unwrap();
        let json_str = std::str::from_utf8(&decoded_bytes).unwrap();
        // Must contain camelCase field names
        assert!(json_str.contains("x402Version"));
        assert!(json_str.contains("accepted"));
        assert!(json_str.contains("payTo"));
        assert!(json_str.contains("maxTimeoutSeconds"));
        assert!(json_str.contains("areFeesSponsored"));
    }

    #[test]
    fn decode_payment_required_round_trips() {
        let req = sample_requirements();
        // Manually encode the requirements
        let json = serde_json::to_vec(&req).unwrap();
        let encoded = BASE64_STANDARD.encode(&json);
        let decoded = decode_payment_required(&encoded).unwrap();
        assert_eq!(decoded.scheme, "exact");
        assert_eq!(decoded.network, "stellar:testnet");
        assert_eq!(decoded.amount, "1000000");
    }

    #[test]
    fn decode_payment_required_invalid_base64_returns_error() {
        let result = decode_payment_required("not-valid-base64!!!");
        assert!(matches!(
            result,
            Err(X402Error::InvalidPaymentRequired { .. })
        ));
    }

    #[test]
    fn decode_payment_required_invalid_json_returns_error() {
        let encoded = BASE64_STANDARD.encode(b"{ not valid json }");
        let result = decode_payment_required(&encoded);
        assert!(matches!(
            result,
            Err(X402Error::InvalidPaymentRequired { .. })
        ));
    }

    /// The decode detail names the subject, the JSON error class, and the
    /// position; a marker value of the wrong type never reaches it.
    #[test]
    fn json_decode_failures_name_class_and_position_without_values() {
        let wrong_type = br#"{"scheme":"exact","maxTimeoutSeconds":"MARKERSECRET"}"#;
        let required = [
            (
                &wrong_type[..],
                "the PAYMENT-REQUIRED payload has a missing field or a field of the wrong \
                 type or value (line 1, column 52)",
            ),
            (
                b"{ MARKERSECRET }",
                "the PAYMENT-REQUIRED payload is not valid JSON (line 1, column 3)",
            ),
            (
                br#"{"scheme":"MARKERSECRET"#,
                "the PAYMENT-REQUIRED payload ends before the value is complete \
                 (line 1, column 23)",
            ),
        ];
        for (json, expected) in required {
            let err = decode_payment_required(&BASE64_STANDARD.encode(json)).unwrap_err();
            let X402Error::InvalidPaymentRequired { detail } = &err else {
                panic!("expected InvalidPaymentRequired, got {err:?}");
            };
            assert_eq!(detail, expected);
            assert!(!format!("{err} {err:?}").contains("MARKER"), "{err:?}");
        }

        let receipt = [
            (
                &br#"{"success":"MARKERSECRET"}"#[..],
                "the PAYMENT-RESPONSE payload has a missing field or a field of the wrong \
                 type or value (line 1, column 25)",
            ),
            (
                b"[MARKERSECRET]",
                "the PAYMENT-RESPONSE payload is not valid JSON (line 1, column 2)",
            ),
        ];
        for (json, expected) in receipt {
            let err = decode_payment_response(&BASE64_STANDARD.encode(json)).unwrap_err();
            let X402Error::ReceiptParseFailed { detail } = &err else {
                panic!("expected ReceiptParseFailed, got {err:?}");
            };
            assert_eq!(detail, expected);
            assert!(!format!("{err} {err:?}").contains("MARKER"), "{err:?}");
        }
    }

    #[test]
    fn decode_payment_response_round_trips() {
        let resp = SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some("GAABC".to_owned()),
            transaction: "abcdef01".to_owned(),
            network: "stellar:testnet".to_owned(),
            amount: Some("1000000".to_owned()),
            extensions: None,
            extra: None,
        };
        let json = serde_json::to_vec(&resp).unwrap();
        let encoded = BASE64_STANDARD.encode(&json);
        let decoded = decode_payment_response(&encoded).unwrap();
        assert!(decoded.success);
        assert_eq!(decoded.network, "stellar:testnet");
    }

    #[test]
    fn decode_payment_response_invalid_returns_error() {
        let result = decode_payment_response("notbase64!!!");
        assert!(matches!(result, Err(X402Error::ReceiptParseFailed { .. })));
    }

    // ── camelCase field-name verification ─────────────────────────────────────

    #[test]
    fn payment_requirements_serialises_to_camel_case() {
        let req = sample_requirements();
        let json = serde_json::to_value(&req).unwrap();
        // Check camelCase field names in the serialised JSON
        assert!(json.get("payTo").is_some(), "payTo must be camelCase");
        assert!(
            json.get("maxTimeoutSeconds").is_some(),
            "maxTimeoutSeconds must be camelCase"
        );
        assert!(json.get("pay_to").is_none(), "snake_case must not appear");
    }

    #[test]
    fn payment_payload_serialises_to_camel_case() {
        let payload = sample_payload(sample_requirements());
        let json = serde_json::to_value(&payload).unwrap();
        assert!(json.get("x402Version").is_some());
        assert!(json.get("x402_version").is_none());
    }

    #[test]
    fn settle_response_serialises_to_camel_case() {
        let resp = SettleResponse {
            success: false,
            error_reason: Some("insufficient_funds".to_owned()),
            error_message: Some("Not enough USDC".to_owned()),
            payer: None,
            transaction: "".to_owned(),
            network: "stellar:testnet".to_owned(),
            amount: None,
            extensions: None,
            extra: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json.get("errorReason").is_some());
        assert!(json.get("errorMessage").is_some());
        assert!(json.get("error_reason").is_none());
    }

    // ── extra is an open map ───────────────────────────────────────────────────

    #[test]
    fn extra_preserves_unknown_fields_on_round_trip() {
        let json_str = r#"{
            "scheme": "exact",
            "network": "stellar:testnet",
            "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
            "amount": "100",
            "payTo": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "maxTimeoutSeconds": 300,
            "extra": {
                "areFeesSponsored": true,
                "unknownField": "someValue"
            }
        }"#;
        let req: PaymentRequirements = serde_json::from_str(json_str).unwrap();
        // Unknown fields in extra are preserved as-is
        assert_eq!(req.extra["areFeesSponsored"], serde_json::Value::Bool(true));
        assert_eq!(
            req.extra["unknownField"],
            serde_json::Value::String("someValue".to_owned())
        );
    }

    #[test]
    fn base64_header_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        let input = format!("{CREDENTIAL_MARKER}!");
        for (error, code, expected) in [
            (
                decode_payment_required(&input).unwrap_err(),
                "x402.invalid_payment_required",
                "invalid payment-required: PAYMENT-REQUIRED must be standard base64",
            ),
            (
                decode_payment_response(&input).unwrap_err(),
                "x402.receipt_parse_failed",
                "receipt parse failed: PAYMENT-RESPONSE must be standard base64",
            ),
        ] {
            assert_eq!(error.wire_code(), code);
            assert_eq!(error.to_string(), expected);
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, "symbol");
        }
    }
}
