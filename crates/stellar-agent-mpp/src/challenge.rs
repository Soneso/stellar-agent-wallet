//! Reads payment challenges and selects the one to pay.

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use stellar_strkey::Strkey;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    CHARGE_INTENT, STELLAR_METHOD, TESTNET_NETWORK,
    context::{HttpRequestContext, McpRequestContext, RequestContext, is_token_byte},
    error::{MppError, MppErrorCode},
    json::{canonical_json, parse_strict_json},
    limits::{
        MAX_CHALLENGE_BYTES, MAX_CHALLENGE_LIFETIME_SECS, MAX_CHALLENGES, MAX_FIELD_BYTES,
        MAX_HEADER_BYTES, MAX_LONG_FIELD_BYTES, MAX_REQUEST_BYTES, MIN_CHALLENGE_LIFETIME_SECS,
    },
};

/// An MPP payment demand and the request that it is for.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema, Serialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum ChallengeInput {
    /// A server demands the payment with HTTP 402.
    Http {
        /// Every `WWW-Authenticate` value of the 402 answer, unchanged.
        www_authenticate: Vec<String>,
        /// `id` of the challenge to pay. Needed only when several fit.
        selected_challenge_id: Option<String>,
        /// The HTTP request that the payment is for.
        context: HttpRequestContext,
    },
    /// An MCP server demands the payment.
    Mcp {
        /// The challenge objects of the payment error, unchanged.
        challenges: Vec<Value>,
        /// `id` of the challenge to pay. Needed only when several fit.
        selected_challenge_id: Option<String>,
        /// The MCP request that the payment is for.
        context: McpRequestContext,
    },
}

/// The selected challenge as the credential returns it to the payee.
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct ChallengeEcho(Value);

impl ChallengeEcho {
    /// Returns the challenge. An HTTP challenge is an object of its parameters, with
    /// their names in lower case.
    #[must_use]
    pub const fn as_value(&self) -> &Value {
        &self.0
    }

    /// Returns the identifier of the challenge.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.0.get("id").and_then(Value::as_str)
    }
}

impl fmt::Debug for ChallengeEcho {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengeEcho([redacted])")
    }
}

/// The terms of a charge, checked by [`select_and_validate`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StellarChargeRequest {
    amount: i128,
    amount_decimal: String,
    currency: String,
    recipient: String,
    description: Option<String>,
    external_id: Option<String>,
}

impl StellarChargeRequest {
    /// Returns the positive amount in the smallest units of the token.
    #[must_use]
    pub const fn amount(&self) -> i128 {
        self.amount
    }

    /// Returns the amount as the challenge wrote it, without a leading zero.
    #[must_use]
    pub fn amount_decimal(&self) -> &str {
        &self.amount_decimal
    }

    /// Returns the C-strkey of the token contract.
    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    /// Returns the G- or C-strkey of the recipient.
    #[must_use]
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// Returns the payee's description of the payment.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns the payee's own reference for the payment.
    #[must_use]
    pub fn external_id(&self) -> Option<&str> {
        self.external_id.as_deref()
    }
}

/// A challenge with the request that it belongs to, checked by
/// [`select_and_validate`].
///
/// Deserializing one checks nothing. Do it only with data that the wallet has
/// authenticated, and never with data from a payee or a host.
#[derive(Clone, Deserialize, Serialize)]
pub struct SelectedChallenge {
    echo: ChallengeEcho,
    request: StellarChargeRequest,
    context: RequestContext,
    /// Unix seconds. The name is part of the stored record.
    effective_expires_at: i64,
    challenge_digest: [u8; 32],
}

impl SelectedChallenge {
    /// Returns the challenge for the credential.
    #[must_use]
    pub const fn echo(&self) -> &ChallengeEcho {
        &self.echo
    }

    /// Returns the checked terms.
    #[must_use]
    pub const fn request(&self) -> &StellarChargeRequest {
        &self.request
    }

    /// Returns the request that the challenge belongs to.
    #[must_use]
    pub const fn context(&self) -> &RequestContext {
        &self.context
    }

    /// Returns the expiry of the challenge in Unix seconds.
    #[must_use]
    pub const fn effective_expires_at(&self) -> i64 {
        self.effective_expires_at
    }

    /// Returns the SHA-256 of the challenge as the credential returns it.
    #[must_use]
    pub const fn challenge_digest(&self) -> &[u8; 32] {
        &self.challenge_digest
    }
}

impl fmt::Debug for SelectedChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelectedChallenge")
            .field("challenge", &"[redacted]")
            .field("request", &self.request)
            .field("effective_expires_at", &self.effective_expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestWire {
    amount: String,
    currency: String,
    recipient: String,
    description: Option<String>,
    external_id: Option<String>,
    method_details: MethodDetailsWire,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MethodDetailsWire {
    network: String,
    fee_payer: Option<bool>,
    credential_types: Option<Vec<String>>,
    /// A new number announces a breaking change of the method. Absent means 1.
    #[serde(default = "first_version")]
    version: Value,
}

fn first_version() -> Value {
    Value::from(1_u64)
}

struct Candidate {
    echo: ChallengeEcho,
    request_value: Value,
    context: RequestContext,
}

/// Selects the one supported Stellar charge and checks its terms.
///
/// Every challenge in the input must parse and carry a `request` within the
/// limits, also one that is not selected. The terms, the other fields and the
/// expiry are checked only for the selected one. If it carries a digest of the
/// HTTP body, the request context must have the same digest.
///
/// `now_unix` is in seconds. Use the same clock reading for the whole prepare.
///
/// # Errors
///
/// - `mpp.challenge_invalid` for a malformed challenge or context encoding, an
///   unknown selected identifier, or an expiry that is missing or more than
///   [`MAX_CHALLENGE_LIFETIME_SECS`] ahead
/// - `mpp.input_too_large` when a limit is exceeded
/// - `mpp.challenge_mismatch` for an invalid context or another body digest
/// - `mpp.challenge_ambiguous` when more than one supported charge is left
/// - `mpp.unsupported_method`, `mpp.unsupported_intent` or
///   `mpp.unsupported_mode` when the wallet cannot pay the charge
/// - `mpp.network_forbidden` for a network other than testnet
/// - `mpp.challenge_expired` when less than [`MIN_CHALLENGE_LIFETIME_SECS`]
///   remain
pub fn select_and_validate(
    input: &ChallengeInput,
    now_unix: i64,
) -> Result<SelectedChallenge, MppError> {
    let (candidates, selected_id) = match input {
        ChallengeInput::Http {
            www_authenticate,
            selected_challenge_id,
            context,
        } => {
            context.validate()?;
            (
                parse_http_candidates(www_authenticate, context)?,
                selected_challenge_id.as_deref(),
            )
        }
        ChallengeInput::Mcp {
            challenges,
            selected_challenge_id,
            context,
        } => {
            context.validate()?;
            (
                parse_mcp_candidates(challenges, context)?,
                selected_challenge_id.as_deref(),
            )
        }
    };
    validate_selected_id(selected_id)?;

    // Kept to say why nothing matched.
    let echoes: Vec<Value> = candidates
        .iter()
        .map(|candidate| candidate.echo.0.clone())
        .collect();
    let mut matching = candidates
        .into_iter()
        .filter(|candidate| {
            let object = candidate.echo.0.as_object();
            let method = object
                .and_then(|value| value.get("method"))
                .and_then(Value::as_str);
            let intent = object
                .and_then(|value| value.get("intent"))
                .and_then(Value::as_str);
            let id = object
                .and_then(|value| value.get("id"))
                .and_then(Value::as_str);
            method == Some(STELLAR_METHOD)
                && intent == Some(CHARGE_INTENT)
                && selected_id.is_none_or(|selected| id == Some(selected))
        })
        .collect::<Vec<_>>();

    if matching.len() > 1 {
        return Err(MppError::new(
            MppErrorCode::ChallengeAmbiguous,
            "multiple supported payment challenges require explicit selection",
        ));
    }
    let candidate = if let Some(candidate) = matching.pop() {
        candidate
    } else {
        return classify_unsupported(&echoes, selected_id);
    };
    validate_candidate(candidate, now_unix)
}

fn validate_candidate(candidate: Candidate, now_unix: i64) -> Result<SelectedChallenge, MppError> {
    let object = candidate.echo.0.as_object().ok_or_else(invalid_challenge)?;
    validate_required_challenge_fields(object)?;
    // Serde also fills a struct from an array by position. This refuses an
    // array as the request or as `methodDetails`.
    if !candidate
        .request_value
        .get("methodDetails")
        .is_some_and(Value::is_object)
    {
        return Err(invalid_challenge());
    }
    let request: RequestWire =
        serde_json::from_value(candidate.request_value).map_err(|_error| {
            MppError::new(
                MppErrorCode::ChallengeInvalid,
                "invalid Stellar charge request",
            )
        })?;
    let terms = validate_request(request)?;
    validate_digest_binding(object, &candidate.context)?;
    let effective_expires_at = challenge_expiry(object, now_unix)?;
    // The digest covers the bytes that the credential carries. The canonical
    // form writes numbers as doubles, so different challenges could share one
    // digest.
    let echo_bytes = serde_json::to_vec(&candidate.echo.0).map_err(|_error| invalid_challenge())?;
    let challenge_digest = Sha256::digest(echo_bytes).into();
    Ok(SelectedChallenge {
        echo: candidate.echo,
        request: terms,
        context: candidate.context,
        effective_expires_at,
        challenge_digest,
    })
}

fn parse_http_candidates(
    fields: &[String],
    context: &HttpRequestContext,
) -> Result<Vec<Candidate>, MppError> {
    validate_challenge_count(fields.len())?;
    let mut total = 0_usize;
    let mut candidates = Vec::new();
    for field in fields {
        if field.len() > MAX_HEADER_BYTES {
            return Err(MppError::input_too_large());
        }
        total = total
            .checked_add(field.len())
            .ok_or_else(MppError::input_too_large)?;
        if total > MAX_CHALLENGE_BYTES {
            return Err(MppError::input_too_large());
        }
        for params in parse_payment_header(field)? {
            let request_encoded = params.get("request").ok_or_else(invalid_challenge)?;
            if request_encoded.contains('=') {
                return Err(invalid_challenge());
            }
            let request_bytes = URL_SAFE_NO_PAD
                .decode(request_encoded)
                .map_err(|_error| invalid_challenge())?;
            if request_bytes.len() > MAX_REQUEST_BYTES {
                return Err(MppError::input_too_large());
            }
            let request_value = parse_strict_json(&request_bytes)?;
            // Only the canonical form is accepted, so that the text has one reading.
            if canonical_json(&request_value)? != request_bytes {
                return Err(invalid_challenge());
            }
            let mut echo = Map::new();
            for (key, value) in params {
                echo.insert(key, Value::String(value));
            }
            candidates.push(Candidate {
                echo: ChallengeEcho(Value::Object(echo)),
                request_value,
                context: RequestContext::Http(context.clone()),
            });
        }
    }
    if candidates.len() > MAX_CHALLENGES {
        return Err(MppError::input_too_large());
    }
    Ok(candidates)
}

fn parse_mcp_candidates(
    challenges: &[Value],
    context: &McpRequestContext,
) -> Result<Vec<Candidate>, MppError> {
    validate_challenge_count(challenges.len())?;
    let mut total = 0_usize;
    challenges
        .iter()
        .map(|challenge| {
            let canonical = canonical_json(challenge)?;
            total = total
                .checked_add(canonical.len())
                .ok_or_else(MppError::input_too_large)?;
            if total > MAX_CHALLENGE_BYTES {
                return Err(MppError::input_too_large());
            }
            let object = challenge.as_object().ok_or_else(invalid_challenge)?;
            let request_value = object
                .get("request")
                .filter(|value| value.is_object())
                .cloned()
                .ok_or_else(invalid_challenge)?;
            // No header limit applies here.
            if canonical_json(&request_value)?.len() > MAX_REQUEST_BYTES {
                return Err(MppError::input_too_large());
            }
            Ok(Candidate {
                echo: ChallengeEcho(challenge.clone()),
                request_value,
                context: RequestContext::Mcp(context.clone()),
            })
        })
        .collect()
}

fn validate_challenge_count(count: usize) -> Result<(), MppError> {
    if count == 0 {
        return Err(invalid_challenge());
    }
    if count > MAX_CHALLENGES {
        return Err(MppError::input_too_large());
    }
    Ok(())
}

fn parse_payment_header(field: &str) -> Result<Vec<BTreeMap<String, String>>, MppError> {
    let bytes = field.as_bytes();
    let mut index = skip_ows(bytes, 0);
    let mut challenges = Vec::new();
    while index < bytes.len() {
        let (scheme, next) = parse_token(bytes, index)?;
        index = next;
        if !scheme.eq_ignore_ascii_case("Payment") {
            return Err(invalid_challenge());
        }
        if index >= bytes.len() || !matches!(bytes[index], b' ' | b'\t') {
            return Err(invalid_challenge());
        }
        index = skip_ows(bytes, index);
        let mut params = BTreeMap::new();
        loop {
            let (name, next) = parse_token(bytes, index)?;
            index = skip_ows(bytes, next);
            if bytes.get(index) != Some(&b'=') {
                return Err(invalid_challenge());
            }
            index = skip_ows(bytes, index + 1);
            let (value, next) = parse_auth_value(bytes, index)?;
            index = skip_ows(bytes, next);
            let normalized = name.to_ascii_lowercase();
            if params.insert(normalized, value).is_some() {
                return Err(invalid_challenge());
            }
            if index == bytes.len() {
                challenges.push(params);
                break;
            }
            if bytes[index] != b',' {
                return Err(invalid_challenge());
            }
            index = skip_ows(bytes, index + 1);
            if index == bytes.len() {
                return Err(invalid_challenge());
            }
            if starts_payment_scheme(bytes, index) {
                challenges.push(params);
                break;
            }
        }
    }
    Ok(challenges)
}

fn parse_token(bytes: &[u8], start: usize) -> Result<(String, usize), MppError> {
    token_run(bytes, start, MAX_FIELD_BYTES)
}

/// Reads a value up to the header limit. The limit of each field applies after
/// the selection, because `request` is longer than any other field.
fn parse_value_token(bytes: &[u8], start: usize) -> Result<(String, usize), MppError> {
    token_run(bytes, start, MAX_HEADER_BYTES)
}

fn token_run(bytes: &[u8], start: usize, max: usize) -> Result<(String, usize), MppError> {
    let mut end = start;
    while end < bytes.len() && is_token_byte(bytes[end]) {
        end += 1;
    }
    if end == start || end - start > max {
        return Err(invalid_challenge());
    }
    let value = std::str::from_utf8(&bytes[start..end]).map_err(|_error| invalid_challenge())?;
    Ok((value.to_owned(), end))
}

fn parse_auth_value(bytes: &[u8], start: usize) -> Result<(String, usize), MppError> {
    if bytes.get(start) != Some(&b'"') {
        return parse_value_token(bytes, start);
    }
    let mut index = start + 1;
    let mut value = Vec::new();
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'"' => {
                let text = String::from_utf8(value).map_err(|_error| invalid_challenge())?;
                return Ok((text, index + 1));
            }
            b'\\' => {
                let escaped = *bytes.get(index + 1).ok_or_else(invalid_challenge)?;
                if escaped.is_ascii_control() {
                    return Err(invalid_challenge());
                }
                value.push(escaped);
                index += 2;
            }
            control if control.is_ascii_control() => return Err(invalid_challenge()),
            other => {
                value.push(other);
                index += 1;
            }
        }
    }
    Err(invalid_challenge())
}

fn starts_payment_scheme(bytes: &[u8], index: usize) -> bool {
    let remaining = &bytes[index..];
    remaining.len() > 7
        && remaining[..7].eq_ignore_ascii_case(b"Payment")
        && matches!(remaining[7], b' ' | b'\t')
}

const fn skip_ows(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    index
}

fn validate_required_challenge_fields(object: &Map<String, Value>) -> Result<(), MppError> {
    for field in ["id", "realm", "method", "intent"] {
        let value = object
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(invalid_challenge)?;
        validate_short_field(value)?;
    }
    if let Some(value) = object.get("description") {
        validate_long_field(value.as_str().ok_or_else(invalid_challenge)?)?;
    }
    if let Some(value) = object.get("opaque") {
        validate_long_field(value.as_str().ok_or_else(invalid_challenge)?)?;
    }
    // Unknown members return to the payee in the credential. The limit keeps
    // them from making the stored record and the credential large.
    for (key, value) in object {
        if matches!(
            key.as_str(),
            "id" | "realm"
                | "method"
                | "intent"
                | "description"
                | "opaque"
                | "request"
                | "expires"
                | "digest"
        ) {
            continue;
        }
        if canonical_json(value)?.len() > MAX_LONG_FIELD_BYTES {
            return Err(MppError::input_too_large());
        }
    }
    Ok(())
}

fn validate_request(request: RequestWire) -> Result<StellarChargeRequest, MppError> {
    let amount = parse_amount(&request.amount)?;
    if !matches!(
        Strkey::from_string(&request.currency),
        Ok(Strkey::Contract(_))
    ) {
        return Err(invalid_challenge());
    }
    if !matches!(
        Strkey::from_string(&request.recipient),
        Ok(Strkey::PublicKeyEd25519(_) | Strkey::Contract(_))
    ) {
        return Err(invalid_challenge());
    }
    let details = request.method_details;
    if details.version.as_u64() != Some(1) {
        return Err(MppError::new(
            MppErrorCode::UnsupportedMode,
            "unsupported Stellar charge version",
        ));
    }
    if details.network != TESTNET_NETWORK {
        return Err(MppError::new(
            MppErrorCode::NetworkForbidden,
            "MPP charge is enabled only on Stellar testnet",
        ));
    }
    if details.fee_payer != Some(true) {
        return Err(MppError::new(
            MppErrorCode::UnsupportedMode,
            "only sponsored pull credentials are supported",
        ));
    }
    if details
        .credential_types
        .as_ref()
        .is_some_and(|types| !types.iter().any(|value| value == "transaction"))
    {
        return Err(MppError::new(
            MppErrorCode::UnsupportedMode,
            "server does not accept transaction credentials",
        ));
    }
    if let Some(description) = request.description.as_deref() {
        validate_long_field(description)?;
    }
    if let Some(external_id) = request.external_id.as_deref() {
        validate_long_field(external_id)?;
    }
    Ok(StellarChargeRequest {
        amount,
        amount_decimal: request.amount,
        currency: request.currency,
        recipient: request.recipient,
        description: request.description,
        external_id: request.external_id,
    })
}

fn parse_amount(value: &str) -> Result<i128, MppError> {
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid_challenge());
    }
    value.parse::<i128>().map_err(|_error| invalid_challenge())
}

fn validate_digest_binding(
    object: &Map<String, Value>,
    context: &RequestContext,
) -> Result<(), MppError> {
    let challenge_digest = object.get("digest").map(|value| {
        value
            .as_str()
            .filter(|digest| digest.starts_with("sha-256=") && digest.len() <= MAX_FIELD_BYTES)
            .ok_or_else(invalid_challenge)
    });
    let Some(challenge_digest) = challenge_digest.transpose()? else {
        return Ok(());
    };
    match context {
        RequestContext::Http(http) if http.content_digest() == Some(challenge_digest) => Ok(()),
        RequestContext::Http(_) => Err(MppError::new(
            MppErrorCode::ChallengeMismatch,
            "challenge body digest does not match request context",
        )),
        RequestContext::Mcp(_) => Err(MppError::new(
            MppErrorCode::ChallengeMismatch,
            "HTTP body digest is not valid for MCP context",
        )),
    }
}

/// Checks the expiry of a challenge and returns it in Unix seconds.
///
/// It is never defaulted or shortened, so every prepare of a challenge sees the
/// same expiry. The replay protection after a lost record relies on the upper
/// limit: a challenge from before the loss has expired when
/// [`MAX_CHALLENGE_LIFETIME_SECS`] have passed.
fn challenge_expiry(object: &Map<String, Value>, now_unix: i64) -> Result<i64, MppError> {
    let maximum = now_unix
        .checked_add(MAX_CHALLENGE_LIFETIME_SECS)
        .ok_or_else(invalid_challenge)?;
    let value = object.get("expires").ok_or_else(|| {
        MppError::new(
            MppErrorCode::ChallengeInvalid,
            "challenge carries no expiry; ask the payee for a challenge with an expires parameter",
        )
    })?;
    let text = value.as_str().ok_or_else(invalid_challenge)?;
    validate_short_field(text)?;
    let expiry = OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|_error| invalid_challenge())?
        .unix_timestamp();
    if expiry > maximum {
        return Err(MppError::new(
            MppErrorCode::ChallengeInvalid,
            "challenge expires more than six minutes ahead",
        ));
    }
    let remaining = expiry
        .checked_sub(now_unix)
        .ok_or_else(MppError::state_unavailable)?;
    if remaining < MIN_CHALLENGE_LIFETIME_SECS {
        return Err(MppError::new(
            MppErrorCode::ChallengeExpired,
            "challenge is expired or too close to expiry",
        ));
    }
    Ok(expiry)
}

fn classify_unsupported<T>(values: &[Value], selected_id: Option<&str>) -> Result<T, MppError> {
    if selected_id.is_some()
        && values
            .iter()
            .all(|value| value.get("id").and_then(Value::as_str) != selected_id)
    {
        return Err(invalid_challenge());
    }
    if values
        .iter()
        .any(|value| value.get("method").and_then(Value::as_str) != Some(STELLAR_METHOD))
    {
        return Err(MppError::new(
            MppErrorCode::UnsupportedMethod,
            "no selected Stellar payment challenge",
        ));
    }
    if values
        .iter()
        .any(|value| value.get("intent").and_then(Value::as_str) != Some(CHARGE_INTENT))
    {
        return Err(MppError::new(
            MppErrorCode::UnsupportedIntent,
            "no selected charge challenge",
        ));
    }
    Err(invalid_challenge())
}

fn validate_selected_id(value: Option<&str>) -> Result<(), MppError> {
    if let Some(id) = value {
        validate_short_field(id)?;
    }
    Ok(())
}

fn validate_short_field(value: &str) -> Result<(), MppError> {
    if value.is_empty()
        || value.len() > MAX_FIELD_BYTES
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(invalid_challenge());
    }
    Ok(())
}

fn validate_long_field(value: &str) -> Result<(), MppError> {
    if value.len() > MAX_LONG_FIELD_BYTES {
        return Err(MppError::input_too_large());
    }
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(invalid_challenge());
    }
    Ok(())
}

const fn invalid_challenge() -> MppError {
    MppError::new(MppErrorCode::ChallengeInvalid, "invalid payment challenge")
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::expect_used,
        clippy::needless_pass_by_value,
        reason = "test fixtures use expect for concise setup"
    )]

    use super::*;
    use crate::{CredentialOutput, build_credential, credential::tests::decode_authorization};
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    /// RFC 3339 form of the Unix timestamp 1_700_000_300.
    const EXPIRES: &str = "2023-11-14T22:18:20Z";

    fn http_context() -> HttpRequestContext {
        HttpRequestContext::new(
            "https://api.example.com",
            "GET",
            "https://api.example.com/resource",
            None,
            None,
        )
        .expect("valid context")
    }

    pub(crate) fn request() -> Value {
        serde_json::json!({
            "amount": "10000000",
            "currency": CONTRACT,
            "methodDetails": {
                "feePayer": true,
                "network": "stellar:testnet"
            },
            "recipient": ACCOUNT
        })
    }

    fn http_input(request: Value) -> ChallengeInput {
        let encoded = URL_SAFE_NO_PAD.encode(canonical_json(&request).expect("canonical request"));
        ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=\"challenge-1\", realm=\"api.example.com\", method=\"stellar\", intent=\"charge\", request={encoded}, expires=\"{EXPIRES}\""
            )],
            selected_challenge_id: None,
            context: http_context(),
        }
    }

    fn mcp_context() -> McpRequestContext {
        McpRequestContext::from_params(
            "server",
            crate::context::McpOperationKind::Tool,
            "charge",
            None,
        )
        .expect("valid context")
    }

    pub(crate) fn mcp_challenge(request: Value) -> Value {
        serde_json::json!({
            "id": "challenge-1",
            "realm": "server",
            "method": "stellar",
            "intent": "charge",
            "expires": EXPIRES,
            "request": request
        })
    }

    pub(crate) fn mcp_input(
        challenges: Vec<Value>,
        selected_challenge_id: Option<&str>,
    ) -> ChallengeInput {
        ChallengeInput::Mcp {
            challenges,
            selected_challenge_id: selected_challenge_id.map(str::to_owned),
            context: mcp_context(),
        }
    }

    #[test]
    fn selects_valid_sponsored_http_charge() {
        let selected =
            select_and_validate(&http_input(request()), 1_700_000_000).expect("valid challenge");
        assert_eq!(selected.request().amount(), 10_000_000);
        assert_eq!(selected.echo().id(), Some("challenge-1"));
        assert_eq!(selected.effective_expires_at(), 1_700_000_300);
    }

    #[test]
    fn exposes_validated_mcp_terms_without_leaking_debug_echo() {
        let mut request = request();
        request["description"] = Value::String("invoice settlement".to_owned());
        request["externalId"] = Value::String("invoice-7".to_owned());
        request["methodDetails"]["credentialTypes"] = serde_json::json!(["transaction", "other"]);
        let mut challenge = mcp_challenge(request);
        challenge["description"] = Value::String("merchant challenge".to_owned());
        challenge["opaque"] = Value::String("round-trip".to_owned());
        challenge["expires"] = Value::String("2023-11-14T22:15:00Z".to_owned());

        let selected = select_and_validate(&mcp_input(vec![challenge], None), 1_700_000_000)
            .expect("valid MCP challenge");
        assert_eq!(selected.request().amount_decimal(), "10000000");
        assert_eq!(selected.request().currency(), CONTRACT);
        assert_eq!(selected.request().recipient(), ACCOUNT);
        assert_eq!(selected.request().description(), Some("invoice settlement"));
        assert_eq!(selected.request().external_id(), Some("invoice-7"));
        assert_eq!(selected.effective_expires_at(), 1_700_000_100);
        assert_eq!(selected.echo().as_value()["opaque"], "round-trip");
        assert_ne!(selected.challenge_digest(), &[0; 32]);
        assert_eq!(
            format!("{:?}", selected.echo()),
            "ChallengeEcho([redacted])"
        );
        let debug = format!("{selected:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("round-trip"));
    }

    #[test]
    fn rejects_duplicate_auth_params_case_insensitively() {
        let input = ChallengeInput::Http {
            www_authenticate: vec![
                "Payment id=a, ID=b, realm=r, method=stellar, intent=charge, request=e30"
                    .to_owned(),
            ],
            selected_challenge_id: None,
            context: http_context(),
        };
        assert!(select_and_validate(&input, 1_700_000_000).is_err());
    }

    #[test]
    fn rejects_noncanonical_amount() {
        let mut invalid = request();
        invalid["amount"] = Value::String("01".to_owned());
        let context = McpRequestContext::from_params(
            "server",
            crate::context::McpOperationKind::Tool,
            "charge",
            None,
        )
        .expect("valid context");
        let input = ChallengeInput::Mcp {
            challenges: vec![serde_json::json!({
                "id": "challenge-1",
                "realm": "server",
                "method": "stellar",
                "intent": "charge",
                "expires": EXPIRES,
                "request": invalid
            })],
            selected_challenge_id: None,
            context,
        };
        assert!(select_and_validate(&input, 1_700_000_000).is_err());
    }

    #[test]
    fn requires_selection_for_multiple_supported_challenges() {
        let context = McpRequestContext::from_params(
            "server",
            crate::context::McpOperationKind::Tool,
            "charge",
            None,
        )
        .expect("valid context");
        let challenge = |id: &str| {
            serde_json::json!({
                "id": id,
                "realm": "server",
                "method": "stellar",
                "intent": "charge",
                "expires": EXPIRES,
                "request": request()
            })
        };
        let input = ChallengeInput::Mcp {
            challenges: vec![challenge("one"), challenge("two")],
            selected_challenge_id: None,
            context,
        };
        let error = select_and_validate(&input, 1_700_000_000).expect_err("ambiguous");
        assert_eq!(error.code(), "mpp.challenge_ambiguous");
    }

    #[test]
    fn explicit_selection_resolves_multiple_supported_challenges() {
        let mut second = mcp_challenge(request());
        second["id"] = Value::String("challenge-2".to_owned());
        let selected = select_and_validate(
            &mcp_input(vec![mcp_challenge(request()), second], Some("challenge-2")),
            1_700_000_000,
        )
        .expect("explicit selection");
        assert_eq!(selected.echo().id(), Some("challenge-2"));
    }

    #[test]
    fn rejects_invalid_charge_request_variants_with_stable_codes() {
        let mut cases = Vec::new();

        for amount in [
            "",
            "0",
            "01",
            "-1",
            "1.0",
            "170141183460469231731687303715884105728",
        ] {
            let mut value = request();
            value["amount"] = Value::String(amount.to_owned());
            cases.push((value, "mpp.challenge_invalid"));
        }
        let mut value = request();
        value["currency"] = Value::String(ACCOUNT.to_owned());
        cases.push((value, "mpp.challenge_invalid"));
        let mut value = request();
        value["recipient"] = Value::String("not-an-account".to_owned());
        cases.push((value, "mpp.challenge_invalid"));
        let mut value = request();
        value
            .as_object_mut()
            .expect("object")
            .remove("methodDetails");
        cases.push((value, "mpp.challenge_invalid"));
        let mut value = request();
        value["methodDetails"]["network"] = Value::String("stellar:pubnet".to_owned());
        cases.push((value, "mpp.network_forbidden"));
        for fee_payer in [Value::Bool(false), Value::Null] {
            let mut value = request();
            value["methodDetails"]["feePayer"] = fee_payer;
            cases.push((value, "mpp.unsupported_mode"));
        }
        let mut value = request();
        value["methodDetails"]["credentialTypes"] = serde_json::json!(["signature"]);
        cases.push((value, "mpp.unsupported_mode"));
        let mut value = request();
        value["description"] = Value::String("x".repeat(MAX_LONG_FIELD_BYTES + 1));
        cases.push((value, "mpp.input_too_large"));
        let mut value = request();
        value["externalId"] = Value::String("bad\nreference".to_owned());
        cases.push((value, "mpp.challenge_invalid"));
        let mut value = request();
        value["externalId"] = Value::String("\n".repeat(MAX_LONG_FIELD_BYTES + 1));
        cases.push((value, "mpp.input_too_large"));
        for version in [
            Value::Null,
            serde_json::json!(2),
            serde_json::json!(1.0),
            serde_json::json!(1.5),
            serde_json::json!("1"),
        ] {
            let mut value = request();
            value["methodDetails"]["version"] = version;
            cases.push((value, "mpp.unsupported_mode"));
        }
        let mut value = request();
        value["methodDetails"]["version"] = serde_json::json!(2);
        value["methodDetails"]["network"] = Value::String("stellar:pubnet".to_owned());
        cases.push((value, "mpp.unsupported_mode"));
        for details in [
            Value::Null,
            serde_json::json!(["stellar:testnet", true, null]),
            serde_json::json!(["stellar:testnet", true, null, 1]),
        ] {
            let mut value = request();
            value["methodDetails"] = details;
            cases.push((value, "mpp.challenge_invalid"));
        }

        for (request, expected) in cases {
            let error = select_and_validate(
                &mcp_input(vec![mcp_challenge(request)], None),
                1_700_000_000,
            )
            .expect_err("invalid request");
            assert_eq!(error.code(), expected);
        }

        // Only HTTP can carry an array as the whole request.
        let valid = request();
        let array = serde_json::json!([
            valid["amount"],
            valid["currency"],
            valid["recipient"],
            null,
            null,
            valid["methodDetails"]
        ]);
        let error = select_and_validate(&http_input(array), 1_700_000_000).expect_err("array");
        assert_eq!(error.code(), "mpp.challenge_invalid");
    }

    #[test]
    fn unknown_request_fields_are_echoed_and_digested_over_both_transports() {
        let extended = |reference: &str| {
            let mut value = request();
            value["unexpected"] = Value::Bool(true);
            value["methodDetails"]["reference"] = Value::String(reference.to_owned());
            value["methodDetails"]["issuedAt"] = Value::String("2023-11-14T22:13:20Z".to_owned());
            value["methodDetails"]["version"] = serde_json::json!(1);
            value
        };
        let http: fn(Value) -> ChallengeInput = http_input;
        let mcp: fn(Value) -> ChallengeInput =
            |request| mcp_input(vec![mcp_challenge(request)], None);
        for input in [http, mcp] {
            let select = |reference: &str| {
                select_and_validate(&input(extended(reference)), 1_700_000_000)
                    .expect("unknown fields are ignored")
            };
            let selected = select("order-1");
            assert_eq!(selected.request().amount(), 10_000_000);
            let xdr = STANDARD.encode([0_u8; 32]);
            let output = build_credential(&selected, ACCOUNT, &xdr).expect("valid credential");
            let (echoed, expected) = match (input(extended("order-1")), output) {
                (
                    ChallengeInput::Http {
                        www_authenticate, ..
                    },
                    CredentialOutput::Http { authorization },
                ) => {
                    let token = www_authenticate[0]
                        .split_once("request=")
                        .and_then(|(_, rest)| rest.split_once(','))
                        .expect("request parameter")
                        .0;
                    (
                        decode_authorization(&authorization)["challenge"].take(),
                        serde_json::json!({
                            "id": "challenge-1",
                            "realm": "api.example.com",
                            "method": "stellar",
                            "intent": "charge",
                            "request": token,
                            "expires": EXPIRES
                        }),
                    )
                }
                (ChallengeInput::Mcp { .. }, CredentialOutput::Mcp { mut credential }) => (
                    credential["challenge"].take(),
                    mcp_challenge(extended("order-1")),
                ),
                _ => unreachable!("the credential follows the transport"),
            };
            assert_eq!(echoed, expected);
            assert_ne!(
                selected.challenge_digest(),
                select("order-2").challenge_digest()
            );
        }
    }

    #[test]
    fn the_challenge_digest_follows_the_echo() {
        let digest_of = |challenge: Value| {
            *select_and_validate(&mcp_input(vec![challenge], None), 1_700_000_000)
                .expect("valid challenge")
                .challenge_digest()
        };
        let parsed = |text: String| serde_json::from_str::<Value>(&text).expect("challenge JSON");
        let sha256 = |bytes: Vec<u8>| <[u8; 32]>::from(Sha256::digest(bytes));

        let mut in_request = mcp_challenge(request());
        in_request["request"]["extension"] = serde_json::json!(["NUMBER"]);
        let mut outer = mcp_challenge(request());
        outer["extension"] = Value::String("NUMBER".to_owned());
        for template in [in_request, outer] {
            let text = template.to_string();
            let with = |number: &str| digest_of(parsed(text.replace("\"NUMBER\"", number)));
            for (left, right) in [("9007199254740992", "9007199254740993"), ("1", "1.0")] {
                assert_ne!(with(left), with(right), "{left} and {right} in {text}");
            }
        }

        let challenge = mcp_challenge(request());
        let reversed: Vec<String> = challenge
            .as_object()
            .expect("object")
            .iter()
            .rev()
            .map(|(key, value)| format!("\"{key}\":{value}"))
            .collect();
        let reversed = parsed(format!("{{{}}}", reversed.join(",")));
        assert_eq!(digest_of(reversed), digest_of(challenge.clone()));
        // Older versions stored the digest of the canonical form.
        assert_eq!(
            digest_of(challenge.clone()),
            sha256(canonical_json(&challenge).expect("canonical challenge"))
        );

        let mut fraction = challenge;
        fraction["extension"] = serde_json::json!(1.0);
        assert_eq!(
            digest_of(fraction.clone()),
            sha256(serde_json::to_vec(&fraction).expect("challenge bytes"))
        );
    }

    #[test]
    fn rejects_invalid_challenge_fields_and_native_shapes() {
        let mut cases = vec![Value::Null, serde_json::json!({"request": request()})];
        for field in ["id", "realm", "method", "intent"] {
            let mut challenge = mcp_challenge(request());
            challenge[field] = Value::String(String::new());
            cases.push(challenge);
        }
        let mut challenge = mcp_challenge(request());
        challenge["description"] = Value::Bool(true);
        cases.push(challenge);
        let mut challenge = mcp_challenge(request());
        challenge["opaque"] = Value::String("x".repeat(MAX_LONG_FIELD_BYTES + 1));
        cases.push(challenge);
        let mut challenge = mcp_challenge(request());
        challenge["request"] = Value::String("not-an-object".to_owned());
        cases.push(challenge);

        for challenge in cases {
            assert!(select_and_validate(&mcp_input(vec![challenge], None), 1_700_000_000).is_err());
        }
    }

    #[test]
    fn enforces_digest_binding_for_http_and_mcp() {
        let digest_of = |body: &[u8]| format!("sha-256={}", STANDARD.encode(Sha256::digest(body)));
        let digest = &digest_of(b"body");
        let context = HttpRequestContext::new(
            "https://api.example.com",
            "POST",
            "https://api.example.com/resource",
            Some(digest),
            None,
        )
        .expect("valid digest context");
        let encoded = URL_SAFE_NO_PAD.encode(canonical_json(&request()).expect("request"));
        let http = |challenge_digest: &str| ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=one, realm=server, method=stellar, intent=charge, digest=\"{challenge_digest}\", request={encoded}, expires=\"{EXPIRES}\""
            )],
            selected_challenge_id: None,
            context: context.clone(),
        };
        assert!(select_and_validate(&http(digest), 1_700_000_000).is_ok());
        assert_eq!(
            select_and_validate(&http(&digest_of(b"another body")), 1_700_000_000)
                .expect_err("mismatched digest")
                .code(),
            "mpp.challenge_mismatch"
        );

        let mut challenge = mcp_challenge(request());
        challenge["digest"] = Value::String(digest.to_owned());
        assert_eq!(
            select_and_validate(&mcp_input(vec![challenge], None), 1_700_000_000)
                .expect_err("HTTP digest on MCP")
                .code(),
            "mpp.challenge_mismatch"
        );
        let mut invalid = mcp_challenge(request());
        invalid["digest"] = Value::Number(1.into());
        assert!(select_and_validate(&mcp_input(vec![invalid], None), 1_700_000_000).is_err());
    }

    #[test]
    fn a_challenge_without_expires_is_refused() {
        let encoded =
            URL_SAFE_NO_PAD.encode(canonical_json(&request()).expect("canonical request"));
        let http = ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=one, realm=server, method=stellar, intent=charge, request={encoded}"
            )],
            selected_challenge_id: None,
            context: http_context(),
        };
        let mut challenge = mcp_challenge(request());
        challenge
            .as_object_mut()
            .expect("challenge object")
            .remove("expires");
        for input in [http, mcp_input(vec![challenge], None)] {
            let error = select_and_validate(&input, 1_700_000_000).expect_err("no expiry");
            assert_eq!(error.code(), "mpp.challenge_invalid");
            assert_eq!(
                error.message(),
                "challenge carries no expiry; ask the payee for a challenge with an expires parameter"
            );
        }
    }

    fn expiring_at(expires_unix: i64) -> ChallengeInput {
        let mut challenge = mcp_challenge(request());
        challenge["expires"] = Value::String(crate::sponsored::tests::rfc3339(expires_unix));
        mcp_input(vec![challenge], None)
    }

    #[test]
    fn a_challenge_expiring_past_the_lifetime_cap_is_refused() {
        assert_eq!(MAX_CHALLENGE_LIFETIME_SECS, 6 * 60);
        let now = 1_700_000_000;
        for expires in [now + MAX_CHALLENGE_LIFETIME_SECS + 1, now + 3600] {
            let error = select_and_validate(&expiring_at(expires), now).expect_err("late expiry");
            assert_eq!(error.code(), "mpp.challenge_invalid");
            assert_eq!(
                error.message(),
                "challenge expires more than six minutes ahead"
            );
        }
    }

    #[test]
    fn a_challenge_at_the_lifetime_cap_keeps_its_own_expiry() {
        let now = 1_700_000_000;
        for expires in [
            now + MAX_CHALLENGE_LIFETIME_SECS,
            now + MIN_CHALLENGE_LIFETIME_SECS,
        ] {
            let selected =
                select_and_validate(&expiring_at(expires), now).expect("expiry in the window");
            assert_eq!(selected.effective_expires_at(), expires);
        }
    }

    #[test]
    fn a_reference_default_expiry_survives_a_fast_payee_clock() {
        let now = 1_700_000_000;
        let expires = now + 300 + 59;
        let selected = select_and_validate(&expiring_at(expires), now).expect("reference default");
        assert_eq!(selected.effective_expires_at(), expires);
    }

    #[test]
    fn a_challenge_below_the_minimum_lifetime_is_expired() {
        let now = 1_700_000_000;
        let error = select_and_validate(&expiring_at(now + MIN_CHALLENGE_LIFETIME_SECS - 1), now)
            .expect_err("too close to expiry");
        assert_eq!(error.code(), "mpp.challenge_expired");
    }

    #[test]
    fn refuses_malformed_and_elapsed_expiries() {
        let challenge_with_expiry = |expires: Value| {
            let mut challenge = mcp_challenge(request());
            challenge["expires"] = expires;
            mcp_input(vec![challenge], None)
        };
        for expires in [
            Value::Bool(true),
            Value::String("not-a-date".to_owned()),
            Value::String("2023-11-14T22:13:30Z".to_owned()),
        ] {
            assert!(select_and_validate(&challenge_with_expiry(expires), 1_700_000_000).is_err());
        }
        assert!(
            select_and_validate(&mcp_input(vec![mcp_challenge(request())], None), i64::MAX)
                .is_err()
        );
        let before_epoch = Value::String("1960-01-01T00:00:00Z".to_owned());
        assert_eq!(
            select_and_validate(
                &challenge_with_expiry(before_epoch),
                i64::MAX - MAX_CHALLENGE_LIFETIME_SECS
            )
            .expect_err("the remaining time is out of range")
            .code(),
            "mpp.state_unavailable"
        );
    }

    #[test]
    fn classifies_unsupported_and_unknown_selections() {
        let mut unsupported_method = mcp_challenge(request());
        unsupported_method["method"] = Value::String("evm".to_owned());
        assert_eq!(
            select_and_validate(&mcp_input(vec![unsupported_method], None), 1_700_000_000)
                .expect_err("method")
                .code(),
            "mpp.unsupported_method"
        );
        let mut unsupported_intent = mcp_challenge(request());
        unsupported_intent["intent"] = Value::String("pay".to_owned());
        assert_eq!(
            select_and_validate(&mcp_input(vec![unsupported_intent], None), 1_700_000_000)
                .expect_err("intent")
                .code(),
            "mpp.unsupported_intent"
        );
        assert_eq!(
            select_and_validate(
                &mcp_input(vec![mcp_challenge(request())], Some("missing")),
                1_700_000_000,
            )
            .expect_err("unknown selection")
            .code(),
            "mpp.challenge_invalid"
        );
        assert!(
            select_and_validate(
                &mcp_input(vec![mcp_challenge(request())], Some("bad\nselection")),
                1_700_000_000,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_empty_oversized_and_malformed_transport_inputs() {
        assert!(select_and_validate(&mcp_input(Vec::new(), None), 1_700_000_000).is_err());
        assert!(
            select_and_validate(
                &mcp_input(vec![mcp_challenge(request()); MAX_CHALLENGES + 1], None),
                1_700_000_000,
            )
            .is_err()
        );
        let huge = Value::String("x".repeat(MAX_CHALLENGE_BYTES + 1));
        assert!(select_and_validate(&mcp_input(vec![huge], None), 1_700_000_000).is_err());

        for header in [
            "Basic token",
            "Payment",
            "Payment id",
            "Payment id=",
            "Payment id=one; realm=server",
            "Payment id=one,",
            "Payment id=\"unterminated",
            "Payment id=\"bad\\",
            "Payment id=\"bad\nvalue\"",
            "Payment id=\"bad\\\nvalue\"",
        ] {
            assert!(parse_payment_header(header).is_err(), "accepted {header:?}");
        }
        // An over-long but header-fitting `id` parses and is then rejected by
        // the semantic short-field bound during selection.
        let long_id = format!(
            "Payment id=\"{}\", realm=server, method=stellar, intent=charge, request=e30",
            "x".repeat(MAX_LONG_FIELD_BYTES + 1)
        );
        assert_eq!(
            parse_payment_header(&long_id)
                .expect("parses structurally")
                .len(),
            1
        );
        let input = ChallengeInput::Http {
            www_authenticate: vec![long_id],
            selected_challenge_id: None,
            context: http_context(),
        };
        assert_eq!(
            select_and_validate(&input, 1_700_000_000)
                .expect_err("semantic id bound")
                .code(),
            "mpp.challenge_invalid"
        );

        let mut input = http_input(request());
        let ChallengeInput::Http {
            www_authenticate, ..
        } = &mut input
        else {
            unreachable!()
        };
        www_authenticate[0].push_str(&" ".repeat(MAX_HEADER_BYTES));
        assert_eq!(
            select_and_validate(&input, 1_700_000_000)
                .expect_err("HTTP header bound")
                .code(),
            "mpp.input_too_large"
        );
    }

    #[test]
    fn rejects_noncanonical_and_oversized_http_request_payloads() {
        let input_for = |encoded: String| ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=one, realm=server, method=stellar, intent=charge, request={encoded}, expires=\"{EXPIRES}\""
            )],
            selected_challenge_id: None,
            context: http_context(),
        };
        assert!(select_and_validate(&input_for("e30=".to_owned()), 1_700_000_000).is_err());
        assert!(select_and_validate(&input_for("!!!!".to_owned()), 1_700_000_000).is_err());
        let noncanonical = URL_SAFE_NO_PAD.encode(br#"{ "amount": 1 }"#);
        assert!(select_and_validate(&input_for(noncanonical), 1_700_000_000).is_err());
        let mut versioned = request();
        versioned["methodDetails"]["version"] = serde_json::json!(1);
        let fraction = String::from_utf8(canonical_json(&versioned).expect("canonical request"))
            .expect("UTF-8 request")
            .replace("\"version\":1", "\"version\":1.0");
        assert_eq!(
            select_and_validate(&input_for(URL_SAFE_NO_PAD.encode(fraction)), 1_700_000_000)
                .expect_err("noncanonical version")
                .code(),
            "mpp.challenge_invalid"
        );
        let oversized = URL_SAFE_NO_PAD.encode(vec![b'x'; MAX_REQUEST_BYTES + 1]);
        assert_eq!(
            select_and_validate(&input_for(oversized), 1_700_000_000)
                .expect_err("request bound")
                .code(),
            "mpp.input_too_large"
        );
    }

    #[test]
    fn http_unsupported_method_and_intent_classify_precisely() {
        let header_with = |method: &str, intent: &str| {
            let encoded =
                URL_SAFE_NO_PAD.encode(canonical_json(&request()).expect("canonical request"));
            ChallengeInput::Http {
                www_authenticate: vec![format!(
                    "Payment id=one, realm=server, method={method}, intent={intent}, request={encoded}"
                )],
                selected_challenge_id: None,
                context: http_context(),
            }
        };
        assert_eq!(
            select_and_validate(&header_with("evm", "charge"), 1_700_000_000)
                .expect_err("HTTP unsupported method")
                .code(),
            "mpp.unsupported_method"
        );
        assert_eq!(
            select_and_validate(&header_with("stellar", "subscription"), 1_700_000_000)
                .expect_err("HTTP unsupported intent")
                .code(),
            "mpp.unsupported_intent"
        );
    }

    #[test]
    fn http_request_param_carries_a_long_description_within_named_limits() {
        // A request with the longest description encodes far beyond
        // `MAX_FIELD_BYTES`, which does not apply to it over HTTP.
        let mut long_request = request();
        long_request["description"] = Value::String("d".repeat(MAX_LONG_FIELD_BYTES));
        let encoded =
            URL_SAFE_NO_PAD.encode(canonical_json(&long_request).expect("canonical request"));
        assert!(encoded.len() > 2 * MAX_FIELD_BYTES);
        let input = ChallengeInput::Http {
            www_authenticate: vec![format!(
                "Payment id=one, realm=server, method=stellar, intent=charge, request={encoded}, expires=\"{EXPIRES}\""
            )],
            selected_challenge_id: None,
            context: http_context(),
        };
        let selected = select_and_validate(&input, 1_700_000_000).expect("long request parses");
        assert_eq!(
            selected.request().description(),
            Some("d".repeat(MAX_LONG_FIELD_BYTES).as_str())
        );
    }

    #[test]
    fn mcp_request_bound_bites_at_exactly_max_request_bytes() {
        // Build a request whose canonical form is exactly MAX_REQUEST_BYTES,
        // using an unknown member as filler.
        let request_of = |filler: usize| {
            let mut value = request();
            value["zzfiller"] = Value::String("x".repeat(filler));
            value
        };
        let base = canonical_json(&request_of(0))
            .expect("canonical base")
            .len();
        let at_limit = request_of(MAX_REQUEST_BYTES - base);
        assert_eq!(
            canonical_json(&at_limit).expect("canonical at-limit").len(),
            MAX_REQUEST_BYTES
        );
        select_and_validate(
            &mcp_input(vec![mcp_challenge(at_limit)], None),
            1_700_000_000,
        )
        .expect("request at the bound");
        // One byte above: the size gate fires first.
        let over_limit = request_of(MAX_REQUEST_BYTES - base + 1);
        assert_eq!(
            select_and_validate(
                &mcp_input(vec![mcp_challenge(over_limit)], None),
                1_700_000_000,
            )
            .expect_err("request bound")
            .code(),
            "mpp.input_too_large"
        );
    }

    #[test]
    fn oversized_unknown_challenge_members_are_bounded() {
        let mut challenge = mcp_challenge(request());
        challenge["extension"] = Value::String("x".repeat(MAX_LONG_FIELD_BYTES + 1));
        assert_eq!(
            select_and_validate(&mcp_input(vec![challenge], None), 1_700_000_000)
                .expect_err("unknown member bound")
                .code(),
            "mpp.input_too_large"
        );
        let mut nested = mcp_challenge(request());
        nested["extension"] = serde_json::json!({ "data": "x".repeat(MAX_LONG_FIELD_BYTES) });
        assert_eq!(
            select_and_validate(&mcp_input(vec![nested], None), 1_700_000_000)
                .expect_err("nested unknown member bound")
                .code(),
            "mpp.input_too_large"
        );
    }

    proptest! {
        #[test]
        fn payment_auth_params_are_order_independent_and_preserve_quoted_values(
            identifier in "[A-Za-z0-9_-]{1,32}",
            realm in "[A-Za-z0-9._ -]{1,32}",
        ) {
            let left = format!(
                "Payment id=\"{identifier}\", realm=\"{realm}\", method=stellar, intent=charge, request=e30"
            );
            let right = format!(
                "Payment request=e30, intent=charge, method=stellar, realm=\"{realm}\", id=\"{identifier}\""
            );
            let left = parse_payment_header(&left).expect("valid left header");
            let right = parse_payment_header(&right).expect("valid right header");
            prop_assert_eq!(&left, &right);
            prop_assert_eq!(left[0].get("id").map(String::as_str), Some(identifier.as_str()));
            prop_assert_eq!(left[0].get("realm").map(String::as_str), Some(realm.as_str()));
        }
    }
}
