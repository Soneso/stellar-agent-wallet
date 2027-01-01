//! The request that a challenge belongs to.
//!
//! Its digest enters the fingerprint and the replay identity of an
//! authorization, so an approval counts only for this request.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use stellar_agent_core::hex::{SHA256_HEX_LEN, is_lower_hex};
use stellar_agent_network::counterparty::validation::parse_https_url;
use url::Url;

use crate::{
    error::{MppError, MppErrorCode},
    json::canonical_json,
    limits::MAX_FIELD_BYTES,
};

/// Two hex characters encode one byte.
const SHA256_DIGEST_BYTES: usize = SHA256_HEX_LEN / 2;

/// Padded base64 encodes each started group of three bytes as four characters.
const SHA256_BASE64_LEN: usize = SHA256_DIGEST_BYTES.div_ceil(3) * 4;

/// The HTTP request that the payment is for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, schemars::JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRequestContext {
    /// Scheme and host of the server, without a path or a final slash: `https://shop.example`.
    origin: String,
    /// Method of the paid request in capitals, for example `GET`.
    http_method: String,
    /// Full address of the paid request, on the same origin and without a fragment.
    canonical_resource: String,
    #[doc = "`sha-256=` and the base64 SHA-256 of the request body. Leave out for a request \
        without a body."]
    content_digest: Option<String>,
    /// SHA-256 of the `Idempotency-Key` header, in lowercase hex. May be missing.
    idempotency_key_hash: Option<String>,
}

impl HttpRequestContext {
    /// Checks the parts of a request and normalizes them.
    ///
    /// `resource` must be an absolute URL on `origin`. Neither may hold a user name
    /// or a password.
    ///
    /// # Errors
    ///
    /// Returns `mpp.challenge_mismatch` for an invalid part or a resource on
    /// another origin.
    pub fn new(
        origin: &str,
        http_method: &str,
        resource: &str,
        content_digest: Option<&str>,
        idempotency_key_hash: Option<&str>,
    ) -> Result<Self, MppError> {
        let invalid_url = |_reason| context_error("invalid HTTPS URL");
        let origin_url = parse_https_url(origin).map_err(invalid_url)?;
        if origin_url.path() != "/"
            || origin_url.query().is_some()
            || origin_url.fragment().is_some()
        {
            return Err(context_error("origin must not contain a resource path"));
        }
        let resource_url = parse_https_url(resource).map_err(invalid_url)?;
        if origin_url.origin() != resource_url.origin() || resource_url.fragment().is_some() {
            return Err(context_error("resource must match the HTTPS origin"));
        }

        let method = normalize_http_method(http_method)?;
        let digest = content_digest.map(validate_content_digest).transpose()?;
        let key_hash = idempotency_key_hash
            .map(|hash| validate_hex_digest(hash, "invalid idempotency-key digest"))
            .transpose()?;

        Ok(Self {
            origin: origin_url.origin().ascii_serialization(),
            http_method: method,
            canonical_resource: resource_url.to_string(),
            content_digest: digest,
            idempotency_key_hash: key_hash,
        })
    }

    /// Returns the HTTPS origin.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Returns the method in upper case.
    #[must_use]
    pub fn http_method(&self) -> &str {
        &self.http_method
    }

    /// Returns the full URL. Its query can hold sensitive data, so show
    /// [`Self::display_resource`] instead.
    #[must_use]
    pub fn canonical_resource(&self) -> &str {
        &self.canonical_resource
    }

    /// Returns the digest of the body with its prefix `sha-256=`.
    #[must_use]
    pub fn content_digest(&self) -> Option<&str> {
        self.content_digest.as_deref()
    }

    /// Returns the URL without its query, for the operator.
    ///
    /// A query can hold sensitive data. The digest of the context still covers it.
    #[must_use]
    pub fn display_resource(&self) -> String {
        match Url::parse(&self.canonical_resource) {
            Ok(mut url) => {
                url.set_query(None);
                url.set_fragment(None);
                url.to_string()
            }
            // The URL was parsed before. If that ever fails, the raw text stays hidden.
            Err(_) => self.origin.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), MppError> {
        let normalized = Self::new(
            &self.origin,
            &self.http_method,
            &self.canonical_resource,
            self.content_digest.as_deref(),
            self.idempotency_key_hash.as_deref(),
        )?;
        if normalized != *self {
            return Err(context_error("HTTP request context is not canonical"));
        }
        Ok(())
    }
}

/// Kind of an MCP request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpOperationKind {
    /// An MCP tool invocation.
    Tool,
    /// An MCP resource read.
    Resource,
    /// An MCP prompt request.
    Prompt,
}

/// The MCP request that the payment is for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, schemars::JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpRequestContext {
    /// Stable name of the MCP server that demands the payment.
    server_identity: String,
    /// Kind of the paid request.
    operation: McpOperationKind,
    /// Name of the tool or prompt, or address of the resource.
    target: String,
    #[doc = "SHA-256 in lowercase hex of the canonical JSON `{\"present\":true,\"value\":PARAMS}`, \
        or of `{\"present\":false}` for a request without parameters."]
    params_digest: String,
}

impl McpRequestContext {
    /// Checks the parts of a call and computes the digest of its parameters.
    ///
    /// No parameters and a JSON `null` give different digests.
    ///
    /// # Errors
    ///
    /// Returns `mpp.challenge_mismatch` for an invalid identity or target, and
    /// `mpp.challenge_invalid` when the parameters cannot be encoded.
    pub fn from_params(
        server_identity: &str,
        operation: McpOperationKind,
        target: &str,
        params: Option<&Value>,
    ) -> Result<Self, MppError> {
        validate_field(server_identity)?;
        validate_field(target)?;
        let mut envelope = Map::new();
        envelope.insert("present".to_owned(), Value::Bool(params.is_some()));
        if let Some(value) = params {
            envelope.insert("value".to_owned(), value.clone());
        }
        let digest = Sha256::digest(canonical_json(&Value::Object(envelope))?);
        Ok(Self {
            server_identity: server_identity.to_owned(),
            operation,
            target: target.to_owned(),
            params_digest: hex::encode(digest),
        })
    }

    /// Returns the identity of the MCP server.
    #[must_use]
    pub fn server_identity(&self) -> &str {
        &self.server_identity
    }

    /// Returns the kind of the operation.
    #[must_use]
    pub const fn operation(&self) -> McpOperationKind {
        self.operation
    }

    /// Returns the name or URI of the target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Returns the digest of the parameters in lowercase hex.
    #[must_use]
    pub fn params_digest(&self) -> &str {
        &self.params_digest
    }

    pub(crate) fn validate(&self) -> Result<(), MppError> {
        validate_field(&self.server_identity)?;
        validate_field(&self.target)?;
        validate_hex_digest(&self.params_digest, "invalid parameters digest")?;
        Ok(())
    }
}

/// Transport-specific request context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, schemars::JsonSchema, Serialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum RequestContext {
    /// HTTP request binding.
    Http(HttpRequestContext),
    /// MCP request binding.
    Mcp(McpRequestContext),
}

impl RequestContext {
    /// Returns the SHA-256 over a versioned prefix and the canonical JSON of the
    /// context.
    ///
    /// # Errors
    ///
    /// Returns `mpp.challenge_mismatch` when the context is not valid or not
    /// normalized, and `mpp.challenge_invalid` when it cannot be encoded.
    pub fn digest(&self) -> Result<[u8; 32], MppError> {
        self.validate()?;
        let value = serde_json::to_value(self).map_err(|_error| {
            MppError::new(
                MppErrorCode::ChallengeInvalid,
                "request context serialization failed",
            )
        })?;
        let bytes = canonical_json(&value)?;
        let mut hash = Sha256::new();
        hash.update(b"stellar-agent-mpp-context:v1\0");
        hash.update(bytes);
        Ok(hash.finalize().into())
    }

    pub(crate) fn validate(&self) -> Result<(), MppError> {
        match self {
            Self::Http(context) => context.validate(),
            Self::Mcp(context) => context.validate(),
        }
    }
}

fn normalize_http_method(value: &str) -> Result<String, MppError> {
    if value.is_empty()
        || value.len() > MAX_FIELD_BYTES
        || !value.bytes().all(is_token_byte)
        || value.eq_ignore_ascii_case("TRACE")
        || value.eq_ignore_ascii_case("CONNECT")
    {
        return Err(context_error("unsupported HTTP method"));
    }
    Ok(value.to_ascii_uppercase())
}

pub(crate) const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Requires `sha-256=` and the padded standard base64 of a SHA-256 digest. The
/// encoded length is checked first, which bounds the decoding.
fn validate_content_digest(value: &str) -> Result<String, MppError> {
    let digest = value
        .strip_prefix("sha-256=")
        .filter(|encoded| encoded.len() == SHA256_BASE64_LEN)
        .and_then(|encoded| STANDARD.decode(encoded).ok());
    if digest.is_none_or(|digest| digest.len() != SHA256_DIGEST_BYTES) {
        return Err(context_error("invalid content digest"));
    }
    Ok(value.to_owned())
}

/// Requires a SHA-256 digest in lowercase hex. `message` names the refused field.
fn validate_hex_digest(value: &str, message: &'static str) -> Result<String, MppError> {
    if !is_lower_hex(value, SHA256_HEX_LEN) {
        return Err(context_error(message));
    }
    Ok(value.to_owned())
}

fn validate_field(value: &str) -> Result<(), MppError> {
    if value.is_empty()
        || value.len() > MAX_FIELD_BYTES
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(context_error("invalid MCP request context"));
    }
    Ok(())
}

const fn context_error(message: &'static str) -> MppError {
    MppError::new(MppErrorCode::ChallengeMismatch, message)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    use super::*;

    /// The content digest of an empty body.
    const SHA256_OF_EMPTY: &str = "sha-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    #[test]
    fn normalizes_http_context() {
        let context = HttpRequestContext::new(
            "https://EXAMPLE.com",
            "post",
            "https://example.com:443/pay?order=1",
            None,
            None,
        )
        .expect("valid context");
        assert_eq!(context.origin(), "https://example.com");
        assert_eq!(context.http_method(), "POST");
        assert_eq!(
            context.canonical_resource(),
            "https://example.com/pay?order=1"
        );
    }

    #[test]
    fn display_resource_strips_query_and_fragment() {
        let context = HttpRequestContext::new(
            "https://merchant.example",
            "POST",
            "https://merchant.example/checkout?order=42&customer=alice",
            None,
            None,
        )
        .expect("valid context");
        assert_eq!(
            context.display_resource(),
            "https://merchant.example/checkout"
        );
        assert!(!context.display_resource().contains("alice"));
        // The full canonical resource (with query) stays bound for replay.
        assert!(context.canonical_resource().contains("customer=alice"));

        let plain = HttpRequestContext::new(
            "https://merchant.example",
            "GET",
            "https://merchant.example/paid",
            None,
            None,
        )
        .expect("valid context");
        assert_eq!(plain.display_resource(), "https://merchant.example/paid");
    }

    #[test]
    fn rejects_cross_origin_context() {
        assert!(
            HttpRequestContext::new(
                "https://example.com",
                "GET",
                "https://other.example/pay",
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn absent_and_null_mcp_params_have_different_digests() {
        let absent = McpRequestContext::from_params("server", McpOperationKind::Tool, "pay", None)
            .expect("valid context");
        let null = McpRequestContext::from_params(
            "server",
            McpOperationKind::Tool,
            "pay",
            Some(&Value::Null),
        )
        .expect("valid context");
        assert_ne!(absent.params_digest(), null.params_digest());
    }

    #[test]
    fn rejects_noncanonical_deserialized_http_context() {
        let context: HttpRequestContext = serde_json::from_value(serde_json::json!({
            "origin": "https://EXAMPLE.com",
            "http_method": "post",
            "canonical_resource": "https://example.com:443/pay",
            "content_digest": null,
            "idempotency_key_hash": null
        }))
        .expect("wire shape");
        assert!(context.validate().is_err());
    }

    #[test]
    fn rejects_malformed_deserialized_mcp_digest() {
        let context: McpRequestContext = serde_json::from_value(serde_json::json!({
            "server_identity": "server",
            "operation": "tool",
            "target": "pay",
            "params_digest": "not-a-sha256-digest"
        }))
        .expect("wire shape");
        assert_eq!(
            context.validate().expect_err("malformed digest").message(),
            "invalid parameters digest"
        );
    }

    #[test]
    fn exposes_mcp_context_fields_and_digest() {
        let context = McpRequestContext::from_params(
            "server.example",
            McpOperationKind::Resource,
            "ledger://entry",
            Some(&serde_json::json!({"z": 1, "a": 2})),
        )
        .expect("valid context");
        assert_eq!(context.server_identity(), "server.example");
        assert_eq!(context.operation(), McpOperationKind::Resource);
        assert_eq!(context.target(), "ledger://entry");
        assert_eq!(context.params_digest().len(), 64);
        assert_ne!(
            RequestContext::Mcp(context).digest().expect("MCP digest"),
            RequestContext::Http(
                HttpRequestContext::new(
                    "https://server.example",
                    "GET",
                    "https://server.example/ledger",
                    None,
                    None,
                )
                .expect("HTTP context")
            )
            .digest()
            .expect("HTTP digest")
        );
    }

    #[test]
    fn rejects_invalid_http_context_components() {
        let invalid = [
            (
                "http://example.com",
                "GET",
                "http://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com/path",
                "GET",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com?query=1",
                "GET",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://user@example.com",
                "GET",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com",
                "TRACE",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com",
                "CONNECT",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com",
                "BAD METHOD",
                "https://example.com/pay",
                None,
                None,
            ),
            (
                "https://example.com",
                "POST",
                "https://example.com/pay#fragment",
                None,
                None,
            ),
            (
                "https://example.com",
                "POST",
                "https://example.com/pay",
                Some("sha-512=abc"),
                None,
            ),
            (
                "https://example.com",
                "POST",
                "https://example.com/pay",
                Some("sha-256="),
                None,
            ),
            (
                "https://example.com",
                "POST",
                "https://example.com/pay",
                None,
                Some("ABC"),
            ),
        ];
        for (origin, method, resource, digest, key_hash) in invalid {
            assert!(
                HttpRequestContext::new(origin, method, resource, digest, key_hash).is_err(),
                "accepted invalid context: {origin} {method} {resource}"
            );
        }
    }

    #[test]
    fn a_content_digest_is_the_padded_base64_of_32_bytes() {
        let unpadded = SHA256_OF_EMPTY.trim_end_matches('=');
        let url_safe = SHA256_OF_EMPTY.replace('+', "-").replace('/', "_");
        let oversized = format!("sha-256={}", STANDARD.encode([0; MAX_FIELD_BYTES]));
        for digest in [
            // Four bytes, 33 bytes, and padding in the middle.
            "sha-256=YWJjZA==",
            "sha-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sha-256====A",
            unpadded,
            &url_safe,
            &oversized,
        ] {
            let error = HttpRequestContext::new(
                "https://example.com",
                "POST",
                "https://example.com/pay",
                Some(digest),
                None,
            )
            .expect_err(digest);
            assert_eq!(error.message(), "invalid content digest", "{digest}");
        }
    }

    #[test]
    fn accepts_canonical_optional_http_digests() {
        let context = HttpRequestContext::new(
            "https://example.com",
            "PATCH",
            "https://example.com/pay",
            Some(SHA256_OF_EMPTY),
            Some(&"a".repeat(64)),
        )
        .expect("canonical optional digests");
        assert_eq!(context.content_digest(), Some(SHA256_OF_EMPTY));
        assert!(format!("{context:?}").contains("PATCH"));
    }

    #[test]
    fn rejects_invalid_mcp_identity_and_target_fields() {
        for (server, target) in [("", "tool"), ("server", ""), ("server\n", "tool")] {
            assert!(
                McpRequestContext::from_params(server, McpOperationKind::Prompt, target, None)
                    .is_err()
            );
        }
    }
}
