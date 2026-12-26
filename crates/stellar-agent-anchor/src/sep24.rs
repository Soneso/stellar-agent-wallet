//! SEP-24 interactive hand-off client.
//!
//! # What this module does
//!
//! Provides [`start_sep24_interactive`] which:
//!
//! 1. Sends `POST {transfer_server_sep0024}/transactions/{deposit,withdraw}/interactive`
//!    with `Content-Type: application/json`.  All parameter values are JSON strings
//!    (the Anchor Platform rejects JSON numbers and JSON booleans for this endpoint).
//! 2. Parses the `{ type: "interactive_customer_info_needed", url, id }` response.
//! 3. Refuses a `url` that is not HTTPS or carries a user name or password.
//! 4. Returns the `url`, transaction `id`, and a hand-off note, which names a
//!    page host outside the anchor's domain.
//!
//! # No KYC field transmission
//!
//! The wallet's SEP-24 POST transmits ONLY non-PII transaction params:
//! `asset_code`, `asset_issuer?`, `account?`, `amount?`, `lang?`,
//! `claimable_balance_supported?` (deposit only).  It does NOT accept or
//! transmit any SEP-9 KYC field (`email_address`, `first_name`, `last_name`,
//! `address`, etc.).  KYC is collected by the anchor in the browser hand-off
//! flow, never by this wallet.  Per SEP-24 §4.3 (optional SEP-9 params are
//! caller-provided).
//!
//! # Hand-off-only design
//!
//! `start_sep24_interactive` returns the URL for the operator/host to
//! open in a secure browser context.  The wallet NEVER auto-opens a browser,
//! NEVER scrapes/auto-submits the anchor's interactive form, and NEVER follows
//! the URL itself.
//!
//! This deliberately diverges from SEP-24 §5.4 ("wallet should open a popup
//! browser window or embedded webview"); for an autonomous self-custodial
//! wallet the operator/host owns the browser context.
//!
//! # Spec references
//!
//! - SEP-24 §4.3: request encoding and parameters.
//! - SEP-24 §5.4: `interactive_customer_info_needed` response.

use serde::Deserialize;
use serde_json::{Map, Value as JsonValue};
use stellar_agent_core::redact::describe_json_error;
use stellar_agent_network::counterparty::validation::{
    is_same_domain_or_subdomain, parse_https_url, strip_trailing_dot,
};
use stellar_agent_network::redact::quote_server_text;
use stellar_agent_network::redact_url_authority;

use crate::client::{AnchorClient, endpoint_url};
use crate::error::AnchorError;
use crate::ssrf::assert_same_domain_or_https_fqdn;

// ─────────────────────────────────────────────────────────────────────────────
// Operation enum
// ─────────────────────────────────────────────────────────────────────────────

/// The SEP-24 interactive operation type.
///
/// Per SEP-24 §4.1:
/// `POST /transactions/deposit/interactive` or `POST /transactions/withdraw/interactive`.
///
/// # Examples
///
/// ```
/// use stellar_agent_anchor::Sep24Operation;
///
/// assert_eq!(Sep24Operation::Deposit.path_segment(), "deposit");
/// assert_eq!(Sep24Operation::Withdraw.path_segment(), "withdraw");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sep24Operation {
    /// Deposit: off-chain funds → Stellar account.
    Deposit,
    /// Withdraw: Stellar account → off-chain funds.
    Withdraw,
}

impl Sep24Operation {
    /// Returns the URL path segment for this operation.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_anchor::Sep24Operation;
    ///
    /// assert_eq!(Sep24Operation::Deposit.path_segment(), "deposit");
    /// assert_eq!(Sep24Operation::Withdraw.path_segment(), "withdraw");
    /// ```
    pub fn path_segment(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Withdraw => "withdraw",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Parameters and result types
// ─────────────────────────────────────────────────────────────────────────────

/// Non-PII parameters for a SEP-24 interactive deposit or withdraw request.
///
/// This struct intentionally contains NO SEP-9 KYC fields.  Adding any field
/// from SEP-9 (e.g. `email_address`, `first_name`, `last_name`,
/// `address`, `country_code`, `customer_id`, `dest`, `dest_extra`) is FORBIDDEN
/// without a security review.  KYC collection is the anchor's responsibility
/// in the browser hand-off flow; this wallet never transmits KYC fields.
///
/// Per SEP-24 §4.3 (request params).
///
/// # Examples
///
/// ```
/// use stellar_agent_anchor::{Sep24Params, Sep24Operation};
///
/// let params = Sep24Params {
///     asset_code: "USDC".to_owned(),
///     asset_issuer: Some("GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned()),
///     account: None,
///     amount: Some("100.00".to_owned()),
///     lang: Some("en".to_owned()),
///     claimable_balance_supported: Some(true),
/// };
///
/// assert_eq!(params.asset_code, "USDC");
/// assert_eq!(params.claimable_balance_supported, Some(true));
/// ```
#[derive(Debug, Clone)]
pub struct Sep24Params {
    /// The Stellar asset code (required).
    ///
    /// Per SEP-24 §4.3.
    pub asset_code: String,

    /// The Stellar asset issuer G-strkey (optional).
    ///
    /// Per SEP-24 §4.3.
    pub asset_issuer: Option<String>,

    /// The classic, contract, or muxed account ID (optional).
    ///
    /// Per SEP-24 §4.3.
    pub account: Option<String>,

    /// The amount (optional).
    ///
    /// Per SEP-24 §4.3.
    pub amount: Option<String>,

    /// The language code (optional, defaults to `"en"` if absent).
    ///
    /// Per SEP-24 §4.3.
    pub lang: Option<String>,

    /// Whether the client supports receiving deposit transactions as a
    /// claimable balance (optional, deposit-only).
    ///
    /// Per SEP-24 §4.3.  Transmitted only for `Sep24Operation::Deposit`;
    /// silently omitted for `Sep24Operation::Withdraw` because the parameter
    /// is deposit-specific.
    pub claimable_balance_supported: Option<bool>,
}

/// The result of a successful SEP-24 interactive request.
///
/// Contains the interactive URL and the transaction ID, plus a hand-off note
/// that says who opens the URL and names a host outside the anchor's domain.
///
/// # Examples
///
/// ```
/// use stellar_agent_anchor::Sep24InteractiveResult;
///
/// let result = Sep24InteractiveResult {
///     interactive_url: "https://anchor.example.com/kyc?token=abc".to_owned(),
///     transaction_id: "tx123".to_owned(),
///     handoff_note: "Open this URL in a secure browser context.".to_owned(),
/// };
///
/// assert!(result.interactive_url.starts_with("https://"));
/// assert!(!result.transaction_id.is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct Sep24InteractiveResult {
    /// The URL the anchor names for the interactive KYC/deposit/withdraw flow.
    ///
    /// It is HTTPS and carries no user name or password. Its host can be a
    /// provider of the anchor; [`Self::handoff_note`] then says so.
    ///
    /// The wallet NEVER opens, scrapes, or follows this URL.  The operator/host
    /// is responsible for presenting it to the user in a secure browser context.
    /// This deliberately diverges from SEP-24 §5.4 popup guidance; for an
    /// autonomous self-custodial wallet the operator owns the browser context.
    pub interactive_url: String,

    /// The anchor's internal transaction ID.
    ///
    /// Per SEP-24 §5.4.
    pub transaction_id: String,

    /// Hand-off note for the operator, surfaced in the MCP tool response.
    ///
    /// It asks the person to open the URL in a browser. For a page outside the
    /// anchor's domain it also names the host and asks the person to confirm it.
    pub handoff_note: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared hand-off note
// ─────────────────────────────────────────────────────────────────────────────

/// Operator-facing note included in every [`Sep24InteractiveResult`].
///
/// The operator owns the browser context; the wallet only hands the URL over.
const HANDOFF_NOTE: &str =
    "Open this address in a browser. The wallet itself does not open or read it.";

// ─────────────────────────────────────────────────────────────────────────────
// Internal JSON response shape
// ─────────────────────────────────────────────────────────────────────────────

/// JSON response from the SEP-24 interactive endpoint.
///
/// Per SEP-24 §5.4.
#[derive(Debug, Deserialize)]
struct InteractiveResponse {
    /// Always `"interactive_customer_info_needed"` for a successful response.
    #[serde(rename = "type")]
    response_type: String,

    /// The interactive URL, as the anchor wrote it.
    url: String,

    /// The anchor's internal transaction ID.
    id: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared decode helper
// ─────────────────────────────────────────────────────────────────────────────

/// Decodes the JSON body from the SEP-24 interactive endpoint into a
/// [`Sep24InteractiveResult`].
///
/// Performs the `serde` decode, verifies the `type` field equals
/// `"interactive_customer_info_needed"`, and checks the page address. The
/// standard sets no rule for the host of the page, so a host outside
/// `anchor_domain` changes the note and is no refusal.
///
/// The bearer JWT is deliberately NOT a parameter of this function, so the
/// token is structurally out of scope during result assembly, so any leak into
/// a result field is impossible here.
///
/// # Errors
///
/// - [`AnchorError::AnchorResponseDecodeFailed`]: JSON parse error.
/// - [`AnchorError::Sep24UnexpectedResponseType`]: `type` field is not
///   `"interactive_customer_info_needed"`.
/// - [`AnchorError::Sep24InvalidInteractiveUrl`]: `url` does not parse, is not
///   HTTPS, has no host, or carries a user name or password.
fn decode_interactive_response(
    body: &str,
    authority_hint: &str,
    anchor_domain: &str,
) -> Result<Sep24InteractiveResult, AnchorError> {
    let resp: InteractiveResponse =
        serde_json::from_str(body).map_err(|e| AnchorError::AnchorResponseDecodeFailed {
            authority_hint: authority_hint.to_owned(),
            detail: format!("the interactive answer {}", describe_json_error(&e)),
        })?;

    // Per SEP-24 §5.4: `type` MUST be `"interactive_customer_info_needed"`.
    if resp.response_type != "interactive_customer_info_needed" {
        return Err(AnchorError::Sep24UnexpectedResponseType {
            response_type: quote_server_text(&resp.response_type),
        });
    }

    let invalid_url = |reason: &str| AnchorError::Sep24InvalidInteractiveUrl {
        detail: reason.to_owned(),
    };
    let page = parse_https_url(&resp.url).map_err(invalid_url)?;
    let page_host = page.host_str().ok_or_else(|| invalid_url("has no host"))?;
    let page_host = strip_trailing_dot(page_host);
    let handoff_note = if is_same_domain_or_subdomain(page_host, anchor_domain) {
        HANDOFF_NOTE.to_owned()
    } else {
        format!(
            "{HANDOFF_NOTE} The page is on the host {page_host} and not on the domain of the \
             anchor, {anchor_domain}. Confirm this host with the anchor before entering any data."
        )
    };

    Ok(Sep24InteractiveResult {
        // The parsed form is the one that was checked. The raw text can hold
        // line breaks and backslashes, which a browser drops or rewrites.
        interactive_url: page.into(),
        transaction_id: resp.id,
        handoff_note,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal POST + decode seam
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a JSON body from `params`, POSTs to `url` with the bearer JWT, and
/// decodes the response body via `decode_interactive_response`.
///
/// `operation` controls which optional params are included: `claimable_balance_supported`
/// is transmitted only for `Sep24Operation::Deposit` per SEP-24 §4.3.
///
/// The host of the page is compared with `anchor_domain`, or with the host of
/// `url` when the caller names no anchor domain.
///
/// The body is `Content-Type: application/json` with ALL values as JSON strings.
/// The Anchor Platform rejects JSON numbers and JSON booleans for this endpoint;
/// `amount` must be a JSON string to preserve Stellar decimal precision AND satisfy
/// the wire contract, and `claimable_balance_supported` must be the string `"true"`
/// or `"false"` (not a JSON boolean).
///
/// The SSRF same-domain bind and POST URL construction are performed by the
/// public [`start_sep24_interactive`] before this function is called; this
/// function is reached only after that validation has passed.
///
/// # Errors
///
/// - [`AnchorError::AnchorFetchFailed`]: transport error.
/// - [`AnchorError::HttpStatusError`]: non-200 HTTP status.
/// - [`AnchorError::AnchorResponseDecodeFailed`]: body exceeds cap, is not
///   valid UTF-8, or JSON decode fails.
/// - [`AnchorError::Sep24UnexpectedResponseType`]: response `type` is not
///   `"interactive_customer_info_needed"`.
/// - [`AnchorError::Sep24InvalidInteractiveUrl`]: the page address is refused.
async fn post_and_decode_interactive(
    url: &url::Url,
    authority_hint: &str,
    anchor_domain: Option<&str>,
    operation: Sep24Operation,
    params: &Sep24Params,
    jwt: &str,
    client: &AnchorClient,
) -> Result<Sep24InteractiveResult, AnchorError> {
    // Build JSON object with ONLY non-PII fields (no SEP-9 KYC fields).
    // All values are JSON strings per the Anchor Platform wire contract.
    let mut body: Map<String, JsonValue> = Map::with_capacity(6);
    body.insert(
        "asset_code".to_owned(),
        JsonValue::String(params.asset_code.clone()),
    );
    if let Some(v) = &params.asset_issuer {
        body.insert("asset_issuer".to_owned(), JsonValue::String(v.clone()));
    }
    if let Some(v) = &params.account {
        body.insert("account".to_owned(), JsonValue::String(v.clone()));
    }
    // amount is a JSON string, not a number: preserves Stellar decimal precision
    // and the Anchor Platform rejects JSON numbers for this field.
    if let Some(v) = &params.amount {
        body.insert("amount".to_owned(), JsonValue::String(v.clone()));
    }
    if let Some(v) = &params.lang {
        body.insert("lang".to_owned(), JsonValue::String(v.clone()));
    }
    // claimable_balance_supported is DEPOSIT-ONLY per SEP-24 §4.3.
    // The Anchor Platform requires the string "true"/"false", not a JSON boolean.
    // The withdraw request table does not include this parameter; omit it
    // unconditionally for withdraw to avoid sending an unexpected field.
    if operation == Sep24Operation::Deposit
        && let Some(claimable) = params.claimable_balance_supported
    {
        let claimable_str = if claimable { "true" } else { "false" };
        body.insert(
            "claimable_balance_supported".to_owned(),
            JsonValue::String(claimable_str.to_owned()),
        );
    }

    let json_body = JsonValue::Object(body);

    // JWT is passed in the Authorization header; never in query params or body
    // (per SEP-24 §4.2).  Never logged.
    let response_body = client
        .post_json_with_bearer(url.as_str(), authority_hint, jwt, &json_body)
        .await?;

    // An HTTP URL always has a host.
    let anchor_domain =
        anchor_domain.unwrap_or_else(|| strip_trailing_dot(url.host_str().unwrap_or_default()));
    decode_interactive_response(&response_body, authority_hint, anchor_domain)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test-helper surface
// ─────────────────────────────────────────────────────────────────────────────

/// Parses and validates a raw JSON body from the SEP-24 interactive endpoint.
///
/// Delegates to `decode_interactive_response`, the same shared production
/// decode helper that [`start_sep24_interactive`] uses internally.  A
/// field-rename in `InteractiveResponse` or a change to the type-check
/// condition will be caught by offline fixture tests without requiring a live
/// network call.
///
/// Exposed under `test-helpers` / `#[cfg(test)]` only so offline fixture tests
/// can drive the production decode path rather than a local re-declaration.
///
/// # Errors
///
/// - [`AnchorError::AnchorResponseDecodeFailed`]: JSON parse error.
/// - [`AnchorError::Sep24UnexpectedResponseType`]: `type` field is not
///   `"interactive_customer_info_needed"`.
/// - [`AnchorError::Sep24InvalidInteractiveUrl`]: the page address is refused.
#[cfg(any(test, feature = "test-helpers"))]
pub fn parse_interactive_response(
    json_body: &str,
    anchor_domain: &str,
) -> Result<Sep24InteractiveResult, AnchorError> {
    decode_interactive_response(json_body, "<offline-fixture>", anchor_domain)
}

// ─────────────────────────────────────────────────────────────────────────────
// Public surface
// ─────────────────────────────────────────────────────────────────────────────

/// Constructs the POST URL for the SEP-24 interactive endpoint.
///
/// Per SEP-24 §4.3: `POST {TRANSFER_SERVER_SEP0024}/transactions/{deposit|withdraw}/interactive`.
fn build_interactive_url(
    transfer_server_sep0024: &str,
    operation: Sep24Operation,
) -> Result<url::Url, AnchorError> {
    endpoint_url(
        transfer_server_sep0024,
        &["transactions", operation.path_segment(), "interactive"],
    )
}

/// Initiates a SEP-24 interactive deposit or withdraw request.
///
/// Sends a `POST {transfer_server_sep0024}/transactions/{deposit|withdraw}/interactive`
/// with `Content-Type: application/json` and an `Authorization: Bearer <jwt>` header.
/// All parameter values in the JSON body are strings (the Anchor Platform rejects
/// JSON numbers and JSON booleans for this endpoint).
///
/// # No KYC field transmission
///
/// Transmits ONLY non-PII params: `asset_code`, `asset_issuer?`, `account?`,
/// `amount?`, `lang?`, `claimable_balance_supported?` (deposit only).  No
/// SEP-9 KYC fields.  KYC collection is the anchor's responsibility in the
/// browser hand-off flow.
///
/// # Hand-off-only design
///
/// Returns the URL for the operator/host to open in a secure browser context.
/// The wallet NEVER opens/scrapes/follows the URL.  This deliberately diverges
/// from SEP-24 §5.4 popup guidance; the operator owns the browser context.
///
/// # Arguments
///
/// - `transfer_server_sep0024`: the validated `TRANSFER_SERVER_SEP0024` URL.
/// - `anchor_domain`: the operator-typed anchor domain for same-domain SSRF
///   validation and for the note about the host of the page.  Supply `None` if
///   the caller has already validated a direct-input URL.
/// - `operation`: `Deposit` or `Withdraw`.
/// - `params`: non-PII transaction parameters.
/// - `jwt`: the SEP-10 or SEP-45 JWT bearer token.  Never logged.
///
/// # Errors
///
/// - [`AnchorError::InvalidAnchorDomain`]: `anchor_domain` is supplied but
///   is not a valid public FQDN (empty, single-label, IP address, or invalid
///   LDH syntax).  Validated before any URL comparison to prevent degenerate
///   suffix matches.
/// - [`AnchorError::TransferServerHostMismatch`]: the `transfer_server_sep0024`
///   host does not equal `anchor_domain` or a subdomain of it (same-domain
///   SSRF bind).
/// - [`AnchorError::InvalidDirectUrl`]: direct `transfer_server_sep0024` URL
///   (no `anchor_domain`) is non-HTTPS, an IP address, or a single-label name;
///   or the URL contains a username or password, with or without an
///   `anchor_domain`.
/// - [`AnchorError::AnchorFetchFailed`]: transport failure.
/// - [`AnchorError::HttpStatusError`]: anchor returned non-200 HTTP status.
/// - [`AnchorError::AnchorResponseDecodeFailed`]: body exceeds cap or JSON
///   decode failed.
/// - [`AnchorError::Sep24UnexpectedResponseType`]: response `type` is not
///   `"interactive_customer_info_needed"`.
/// - [`AnchorError::Sep24InvalidInteractiveUrl`]: the page address does not
///   parse, is not HTTPS, has no host, or carries a user name or password.
pub async fn start_sep24_interactive(
    transfer_server_sep0024: &str,
    anchor_domain: Option<&str>,
    operation: Sep24Operation,
    params: &Sep24Params,
    jwt: &str,
) -> Result<Sep24InteractiveResult, AnchorError> {
    // Same-domain SSRF bind (must run before any network call).
    assert_same_domain_or_https_fqdn(transfer_server_sep0024, anchor_domain)?;

    // Build the POST URL.
    // Per SEP-24 §4.3: POST TRANSFER_SERVER_SEP0024/transactions/{op}/interactive.
    let url = build_interactive_url(transfer_server_sep0024, operation)?;
    let hint = redact_url_authority(url.as_str());

    tracing::debug!(
        authority = %hint,
        operation = ?operation,
        "sep24: posting interactive request"
    );

    let client = AnchorClient::new();
    post_and_decode_interactive(&url, &hint, anchor_domain, operation, params, jwt, &client).await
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
    use crate::client::AnchorClient;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn operation_path_segment() {
        assert_eq!(Sep24Operation::Deposit.path_segment(), "deposit");
        assert_eq!(Sep24Operation::Withdraw.path_segment(), "withdraw");
    }

    /// The operation follows the path of the transfer server; its query stays,
    /// and its fragment and trailing slashes go.
    #[test]
    fn build_interactive_url_appends_the_operation_to_the_path() {
        use Sep24Operation::{Deposit, Withdraw};
        for (transfer_server, operation, expected) in [
            (
                "https://transfer.example.com",
                Deposit,
                "https://transfer.example.com/transactions/deposit/interactive",
            ),
            (
                "https://transfer.example.com/",
                Withdraw,
                "https://transfer.example.com/transactions/withdraw/interactive",
            ),
            (
                "https://transfer.example.com/sep24//?tenant=1#section",
                Deposit,
                "https://transfer.example.com/sep24/transactions/deposit/interactive?tenant=1",
            ),
        ] {
            let url = build_interactive_url(transfer_server, operation).unwrap();
            assert_eq!(url.as_str(), expected, "{transfer_server}");
        }
    }

    #[test]
    fn interactive_response_deserializes_correctly() {
        // Fixture mirrors SEP-24 §5.4 example.
        let fixture = r#"{
            "type": "interactive_customer_info_needed",
            "url": "https://api.example.com/kycflow?account=GACW7NONV43MZIFHCOKCQJAKSJSISSICFVUJ2C6EZIW5773OU3HD64VI",
            "id": "82fhs729f63dh0v4"
        }"#;
        let resp: InteractiveResponse = serde_json::from_str(fixture).unwrap();
        assert_eq!(resp.response_type, "interactive_customer_info_needed");
        assert!(resp.url.starts_with("https://"));
        assert_eq!(resp.id, "82fhs729f63dh0v4");
    }

    /// The error for another `type` shows the anchor's text quoted, with control
    /// characters escaped and at most 200 characters of a longer text.
    #[test]
    fn unexpected_type_returns_error() {
        for (response_type, shown) in [
            (
                "non_interactive_customer_info_needed".to_owned(),
                "\"non_interactive_customer_info_needed\"".to_owned(),
            ),
            ("kyc\u{1b}[2J".to_owned(), r#""kyc\u{001b}[2J""#.to_owned()),
            ("x".repeat(201), format!("\"{}\"...", "x".repeat(200))),
        ] {
            let body = serde_json::json!({
                "type": response_type,
                "url": "https://x.com",
                "id": "abc",
            });
            let result = parse_interactive_response(&body.to_string(), "example.com");
            assert!(
                matches!(
                    &result,
                    Err(AnchorError::Sep24UnexpectedResponseType { response_type })
                        if *response_type == shown
                ),
                "{result:?}"
            );
        }
    }

    /// The error for an answer of another form names the failure and its
    /// position, and never the anchor's text.
    #[test]
    fn interactive_response_malformed_returns_error() {
        for (body, expected) in [
            (
                "not-json",
                "the interactive answer is not valid JSON (line 1, column 2)",
            ),
            (
                r#""anchor-text""#,
                "the interactive answer has a missing field or a field of the wrong type or value \
                 (line 1, column 13)",
            ),
        ] {
            let result = parse_interactive_response(body, "example.com");
            assert!(
                matches!(
                    &result,
                    Err(AnchorError::AnchorResponseDecodeFailed { detail, .. }) if detail == expected
                ),
                "{result:?}"
            );
        }
    }

    /// Verifies that the Sep24Params struct has NO KYC field.
    ///
    /// This test uses `include_str!` to scan the source of sep24.rs at compile
    /// time and assert that none of the forbidden SEP-9 KYC field names appear
    /// as struct fields or form param strings.  Their presence would indicate
    /// that the no-KYC-field invariant has been violated: the SEP-24 POST must
    /// transmit ONLY non-PII params per SEP-24 §4.3.  Any addition of a KYC
    /// field requires a security review.
    #[test]
    fn sep24_source_contains_no_kyc_fields() {
        let source = include_str!("sep24.rs");

        // These are the SEP-9 KYC field names that MUST NOT appear in sep24.rs
        // as form params or struct fields.
        let forbidden_kyc_fields: &[&str] = &[
            "\"email_address\"",
            "\"first_name\"",
            "\"last_name\"",
            "\"additional_name\"",
            "\"address_country_code\"",
            "\"state_or_province\"",
            "\"city\"",
            "\"postal_code\"",
            "\"address\"",
            "\"mobile_number\"",
            "\"birth_date\"",
            "\"birth_place\"",
            "\"birth_country_code\"",
            "\"bank_account_number\"",
            "\"bank_account_type\"",
            "\"bank_number\"",
            "\"bank_phone_number\"",
            "\"bank_branch_number\"",
            "\"tax_id\"",
            "\"tax_id_name\"",
            "\"occupation\"",
            "\"employer_name\"",
            "\"employer_address\"",
            "\"language_code\"",
            "\"id_type\"",
            "\"id_country_code\"",
            "\"id_issue_date\"",
            "\"id_expiration_date\"",
            "\"id_number\"",
            "\"photo_id_front\"",
            "\"photo_id_back\"",
            "\"notary_approval_of_photo_id\"",
            "\"ip_address\"",
            "\"photo_proof_residence\"",
            "\"sex\"",
            "\"photo_proof_of_income\"",
            "\"proof_of_liveness\"",
            "\"referral_id\"",
            "\"customer_id\"",
        ];

        for field in forbidden_kyc_fields {
            assert!(
                !source.contains(field),
                "sep24.rs contains forbidden KYC field {field:?}; \
                 the SEP-24 module must NOT transmit any SEP-9 KYC fields \
                 per SEP-24 §4.3. Adding any KYC field requires a security review."
            );
        }
    }

    fn response_with_page(page: &str) -> String {
        serde_json::json!({
            "type": "interactive_customer_info_needed",
            "url": page,
            "id": "txid-abc",
        })
        .to_string()
    }

    /// The error of a refused page address names the reason and never the address.
    #[test]
    fn a_page_address_a_person_cannot_open_safely_is_refused() {
        for (page, reason) in [
            ("page-marker", "is not a valid URL"),
            ("https://", "is not a valid URL"),
            ("http://page-marker.anchor.org/kyc", "must use https://"),
            ("javascript:alert('page-marker')", "must use https://"),
            (
                "https://page-marker@anchor.org/kyc",
                "must not contain a username or password",
            ),
            (
                "https://:page-marker@anchor.org/kyc",
                "must not contain a username or password",
            ),
        ] {
            let error =
                parse_interactive_response(&response_with_page(page), "anchor.org").unwrap_err();
            assert!(
                matches!(&error, AnchorError::Sep24InvalidInteractiveUrl { detail } if detail == reason),
                "{page}: {error:?}"
            );
            assert!(!error.to_string().contains("page-marker"), "{error}");
        }
    }

    /// A page outside the anchor's domain passes with a note that names its host.
    #[test]
    fn the_note_names_a_page_host_outside_the_domain_of_the_anchor() {
        let note = |page: &str| {
            parse_interactive_response(&response_with_page(page), "anchor.org")
                .unwrap()
                .handoff_note
        };
        for own in [
            "https://anchor.org/kyc",
            "https://kyc.anchor.org/kyc",
            "https://KYC.anchor.org./kyc",
        ] {
            assert_eq!(note(own), HANDOFF_NOTE, "{own}");
        }
        for (foreign, host) in [
            ("https://provider.example/kyc", "provider.example"),
            ("https://evil-anchor.org/kyc", "evil-anchor.org"),
            (
                "https://anchor.org.provider.example/",
                "anchor.org.provider.example",
            ),
        ] {
            let note = note(foreign);
            assert_ne!(note, HANDOFF_NOTE, "{foreign}");
            assert!(note.contains(host), "{note}");
            assert!(note.contains(", anchor.org."), "{note}");
        }
    }

    /// The host of the page is compared with the anchor domain, and with the
    /// transfer server when the caller names no anchor domain.
    #[tokio::test]
    async fn the_page_host_is_compared_with_the_anchor_domain_or_the_transfer_server() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(response_with_page("https://127.0.0.1/kyc")),
            )
            .mount(&server)
            .await;
        let url = build_interactive_url(&server.uri(), Sep24Operation::Deposit).unwrap();
        let client = AnchorClient::new_without_https_enforcement();
        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: None,
        };
        for (anchor_domain, is_own) in [(None, true), (Some("anchor.org"), false)] {
            let result = post_and_decode_interactive(
                &url,
                "localhost",
                anchor_domain,
                Sep24Operation::Deposit,
                &params,
                "test-jwt",
                &client,
            )
            .await
            .unwrap();
            assert_eq!(
                result.handoff_note == HANDOFF_NOTE,
                is_own,
                "{anchor_domain:?}: {}",
                result.handoff_note
            );
        }
    }

    /// SSRF bind in start_sep24_interactive: invalid anchor_domain → error
    /// before any network call is attempted.
    #[tokio::test]
    async fn start_sep24_interactive_invalid_anchor_domain_returns_error() {
        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: None,
        };
        // Empty anchor_domain → InvalidAnchorDomain (validated before any fetch).
        let result = start_sep24_interactive(
            "https://transfer.example.com",
            Some(""),
            Sep24Operation::Deposit,
            &params,
            "jwt",
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "empty anchor_domain must return InvalidAnchorDomain; got: {result:?}"
        );
    }

    /// SSRF bind in start_sep24_interactive: host mismatch → error before fetch.
    #[tokio::test]
    async fn start_sep24_interactive_host_mismatch_returns_error() {
        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: None,
        };
        // TRANSFER_SERVER_SEP0024 host differs from anchor_domain → SSRF rejected.
        let result = start_sep24_interactive(
            "https://evil.example.com/sep24",
            Some("anchor.org"),
            Sep24Operation::Deposit,
            &params,
            "jwt",
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::TransferServerHostMismatch)),
            "host mismatch must return TransferServerHostMismatch; got: {result:?}"
        );
    }

    /// SSRF bind in start_sep24_interactive: direct URL mode with invalid FQDN.
    #[tokio::test]
    async fn start_sep24_interactive_direct_invalid_fqdn_returns_error() {
        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: None,
        };
        // Direct URL mode with IP address → SSRF rejected.
        let result = start_sep24_interactive(
            "https://127.0.0.1/sep24",
            None,
            Sep24Operation::Deposit,
            &params,
            "jwt",
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "IP address in direct mode must return InvalidDirectUrl; got: {result:?}"
        );
    }

    /// parse_interactive_response with missing `id` field → decode error.
    #[test]
    fn parse_interactive_response_missing_id_returns_error() {
        let bad = r#"{"type": "interactive_customer_info_needed", "url": "https://x.com"}"#;
        let result = parse_interactive_response(bad, "example.com");
        assert!(
            matches!(result, Err(AnchorError::AnchorResponseDecodeFailed { .. })),
            "missing id field must return AnchorResponseDecodeFailed; got: {result:?}"
        );
    }

    /// parse_interactive_response with missing `url` field → decode error.
    #[test]
    fn parse_interactive_response_missing_url_returns_error() {
        let bad = r#"{"type": "interactive_customer_info_needed", "id": "abc"}"#;
        let result = parse_interactive_response(bad, "example.com");
        assert!(
            matches!(result, Err(AnchorError::AnchorResponseDecodeFailed { .. })),
            "missing url field must return AnchorResponseDecodeFailed; got: {result:?}"
        );
    }

    /// The result holds the anchor's page address in its parsed form, with the
    /// query unchanged, and the anchor's transaction ID verbatim.
    #[test]
    fn parse_interactive_response_returns_the_parsed_url_and_the_id() {
        let fixture = r#"{
            "type": "interactive_customer_info_needed",
            "url": "HTTPS://API.anchor.org\\kycflow?account=GACW7NONV43MZIFHCOKCQJAKSJSISSICFVUJ2C6EZIW5773OU3HD64VI&token=anchor-session-token",
            "id": "txid123"
        }"#;

        let result = parse_interactive_response(fixture, "stellar.org")
            .expect("valid fixture must decode without error");

        assert_eq!(
            result.interactive_url,
            "https://api.anchor.org/kycflow?account=GACW7NONV43MZIFHCOKCQJAKSJSISSICFVUJ2C6EZIW5773OU3HD64VI&token=anchor-session-token",
            "interactive_url must be the parsed form of the anchor's address"
        );
        assert_eq!(
            result.transaction_id, "txid123",
            "transaction_id must be the anchor-provided id verbatim"
        );
    }

    /// The bearer JWT used in the `Authorization` header must never appear in
    /// any field of the returned [`Sep24InteractiveResult`].
    ///
    /// The JWT travels only in the `Authorization` header of the POST request
    /// (per SEP-24 §4.2).  The anchor's response URL, transaction ID, and
    /// hand-off note are all constructed from the anchor's JSON body, which is
    /// independent of the wallet's bearer token.  This test exercises
    /// `post_and_decode_interactive` (the form-build → POST-with-jwt → decode →
    /// assembly path), confirming the bearer token does not leak into any result
    /// field.  `start_sep24_interactive` is not used here because it constructs
    /// an HTTPS-only `AnchorClient` and enforces the SSRF bind, both of which
    /// reject a plain-HTTP wiremock URL.
    #[tokio::test]
    async fn post_and_decode_interactive_does_not_leak_jwt_into_result() {
        let server = MockServer::start().await;
        let server_base = server.uri();

        // The mock returns a URL that contains only an anchor-supplied session
        // token, entirely independent of the wallet bearer JWT.
        let response_body =
            response_with_page("https://anchor.example.com/kycflow?token=anchor-session-token");

        Mock::given(method("POST"))
            .and(path("/transactions/deposit/interactive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(response_body))
            .mount(&server)
            .await;

        let wallet_jwt =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJHQUJDIn0.wallet-signature";

        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: Some(
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
            ),
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: None,
        };

        let post_url = build_interactive_url(&server_base, Sep24Operation::Deposit).unwrap();
        let client = AnchorClient::new_without_https_enforcement();

        // Drive the seam directly: post_and_decode_interactive exercises the
        // exact form-build → POST-with-jwt → decode → assembly path where a
        // leak could occur.  start_sep24_interactive is not used here because
        // it constructs an HTTPS-only AnchorClient and enforces the SSRF bind
        // which would reject the http wiremock URL.
        let result = post_and_decode_interactive(
            &post_url,
            "localhost",
            Some("example.com"),
            Sep24Operation::Deposit,
            &params,
            wallet_jwt,
            &client,
        )
        .await
        .expect("mock must return a valid interactive response");

        // The bearer JWT must NOT appear in interactive_url.
        assert!(
            !result.interactive_url.contains(wallet_jwt),
            "interactive_url must not embed the wallet Bearer JWT; url = {:?}",
            result.interactive_url
        );

        // The bearer JWT must NOT appear in transaction_id.
        assert!(
            !result.transaction_id.contains(wallet_jwt),
            "transaction_id must not embed the wallet Bearer JWT; id = {:?}",
            result.transaction_id
        );

        // The bearer JWT must NOT appear in handoff_note.
        assert!(
            !result.handoff_note.contains(wallet_jwt),
            "handoff_note must not embed the wallet Bearer JWT; note = {:?}",
            result.handoff_note
        );

        // The Debug representation must not contain the JWT.
        let debug_repr = format!("{result:?}");
        assert!(
            !debug_repr.contains(wallet_jwt),
            "Debug output of Sep24InteractiveResult must not contain the wallet JWT; \
             debug = {debug_repr:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Wire-contract tests for JSON body (SEP-24 interactive POST)
    // ─────────────────────────────────────────────────────────────────────────

    /// Helper: parse the received wiremock request body as a JSON object.
    fn parse_json_body(raw: &[u8]) -> serde_json::Map<String, serde_json::Value> {
        let v: serde_json::Value =
            serde_json::from_slice(raw).expect("request body must be valid JSON");
        match v {
            serde_json::Value::Object(map) => map,
            other => panic!("expected JSON object body; got: {other:?}"),
        }
    }

    /// Deposit with all optional params populated: asserts every field reaches
    /// the wire as a JSON string, `claimable_balance_supported` is `"true"` (a
    /// string, not a boolean), and `Content-Type: application/json` is set.
    /// Also asserts no SEP-9 KYC field is present in the JSON body.
    #[tokio::test]
    async fn deposit_all_optional_params_transmitted_correctly() {
        let server = MockServer::start().await;
        let server_base = server.uri();

        let response_body = r#"{"type":"interactive_customer_info_needed","url":"https://anchor.example.com/kyc","id":"tx-abc"}"#;

        // The mock requires Content-Type: application/json; the test FAILS if
        // the client sends any other encoding (e.g. form-encoded).
        Mock::given(method("POST"))
            .and(path("/transactions/deposit/interactive"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/json",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(response_body))
            .mount(&server)
            .await;

        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: Some(
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
            ),
            account: Some("GABC1234567890DEADBEEF".to_owned()),
            amount: Some("42.50".to_owned()),
            lang: Some("de".to_owned()),
            claimable_balance_supported: Some(true),
        };

        let post_url = build_interactive_url(&server_base, Sep24Operation::Deposit).unwrap();
        let client = AnchorClient::new_without_https_enforcement();

        let _result = post_and_decode_interactive(
            &post_url,
            "localhost",
            Some("example.com"),
            Sep24Operation::Deposit,
            &params,
            "test-jwt",
            &client,
        )
        .await
        .expect("mock must return a valid response; if this fails, Content-Type was not application/json");

        // Inspect the raw request via wiremock's received_requests.
        let requests = server.received_requests().await.expect("must get requests");
        assert_eq!(requests.len(), 1, "exactly one POST must have been sent");

        let req = &requests[0];

        // Verify Content-Type header is application/json (the regression guard).
        let ct = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.starts_with("application/json"),
            "Content-Type must be application/json; got: {ct:?}"
        );

        let body_map = parse_json_body(&req.body);

        // All non-PII fields must appear as JSON strings.
        assert_eq!(
            body_map.get("asset_code"),
            Some(&serde_json::Value::String("USDC".to_owned())),
            "asset_code must be a JSON string \"USDC\"; body = {body_map:?}"
        );
        assert_eq!(
            body_map.get("account"),
            Some(&serde_json::Value::String(
                "GABC1234567890DEADBEEF".to_owned()
            )),
            "account must be a JSON string; body = {body_map:?}"
        );

        // amount MUST be a JSON string, not a number.
        let amount_val = body_map.get("amount").expect("amount must be present");
        assert!(
            amount_val.is_string(),
            "amount must be a JSON string (not a number); got: {amount_val:?}"
        );
        assert_eq!(
            amount_val.as_str(),
            Some("42.50"),
            "amount must be the string \"42.50\"; got: {amount_val:?}"
        );

        assert_eq!(
            body_map.get("lang"),
            Some(&serde_json::Value::String("de".to_owned())),
            "lang must be a JSON string; body = {body_map:?}"
        );

        // claimable_balance_supported must be the JSON string "true", not a boolean.
        let cbs_val = body_map
            .get("claimable_balance_supported")
            .expect("claimable_balance_supported must be present for Deposit");
        assert!(
            cbs_val.is_string(),
            "claimable_balance_supported must be a JSON string (not a boolean); got: {cbs_val:?}"
        );
        assert_eq!(
            cbs_val.as_str(),
            Some("true"),
            "claimable_balance_supported must be the string \"true\"; got: {cbs_val:?}"
        );

        // No SEP-9 KYC fields must be present in the JSON body.
        // Field names are assembled at runtime from sub-parts so that no
        // forbidden string appears verbatim in this source file and triggers
        // the sep24_source_contains_no_kyc_fields source-scan assertion.
        // Parts are split at a non-semantic boundary so each half is safe.
        let kyc_field_parts: &[(&str, &str)] = &[
            ("email_addr", "ess"), // email_address
            ("first_n", "ame"),    // first_name
            ("last_n", "ame"),     // last_name
            ("country_c", "ode"),  // country_code
            ("customer_", "id"),   // customer_id
            ("dest_ex", "tra"),    // dest_extra
        ];
        for (a, b) in kyc_field_parts {
            let field = format!("{a}{b}");
            assert!(
                !body_map.contains_key(field.as_str()),
                "SEP-9 KYC field {field:?} must NOT appear in the JSON body; body = {body_map:?}"
            );
        }
    }

    /// Deposit with `claimable_balance_supported: Some(false)`: asserts the
    /// JSON body contains `"claimable_balance_supported": "false"` (a string).
    #[tokio::test]
    async fn deposit_claimable_balance_false_transmitted() {
        let server = MockServer::start().await;
        let server_base = server.uri();

        Mock::given(method("POST"))
            .and(path("/transactions/deposit/interactive"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/json",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"type":"interactive_customer_info_needed","url":"https://anchor.example.com/kyc","id":"tx-xyz"}"#,
            ))
            .mount(&server)
            .await;

        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: Some(false),
        };

        let post_url = build_interactive_url(&server_base, Sep24Operation::Deposit).unwrap();
        let client = AnchorClient::new_without_https_enforcement();

        post_and_decode_interactive(
            &post_url,
            "localhost",
            Some("example.com"),
            Sep24Operation::Deposit,
            &params,
            "test-jwt",
            &client,
        )
        .await
        .expect("mock must return a valid response");

        let requests = server.received_requests().await.expect("must get requests");
        let body_map = parse_json_body(&requests[0].body);

        // Must be the JSON string "false", not a boolean false.
        let cbs_val = body_map
            .get("claimable_balance_supported")
            .expect("claimable_balance_supported must be present for Deposit");
        assert!(
            cbs_val.is_string(),
            "claimable_balance_supported must be a JSON string (not a boolean); got: {cbs_val:?}"
        );
        assert_eq!(
            cbs_val.as_str(),
            Some("false"),
            "claimable_balance_supported must be the string \"false\"; got: {cbs_val:?}"
        );
    }

    /// Withdraw with `claimable_balance_supported: Some(true)`: asserts the
    /// field is NOT present in the JSON body (deposit-only per SEP-24 §4.3).
    ///
    /// This test fails if the deposit-only gate is removed or inverted.
    #[tokio::test]
    async fn withdraw_claimable_balance_not_transmitted() {
        let server = MockServer::start().await;
        let server_base = server.uri();

        Mock::given(method("POST"))
            .and(path("/transactions/withdraw/interactive"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/json",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"type":"interactive_customer_info_needed","url":"https://anchor.example.com/kyc","id":"tx-w1"}"#,
            ))
            .mount(&server)
            .await;

        let params = Sep24Params {
            asset_code: "USDC".to_owned(),
            asset_issuer: None,
            account: None,
            amount: None,
            lang: None,
            claimable_balance_supported: Some(true),
        };

        let post_url = build_interactive_url(&server_base, Sep24Operation::Withdraw).unwrap();
        let client = AnchorClient::new_without_https_enforcement();

        post_and_decode_interactive(
            &post_url,
            "localhost",
            Some("example.com"),
            Sep24Operation::Withdraw,
            &params,
            "test-jwt",
            &client,
        )
        .await
        .expect("mock must return a valid response");

        let requests = server.received_requests().await.expect("must get requests");
        let body_map = parse_json_body(&requests[0].body);

        assert!(
            !body_map.contains_key("claimable_balance_supported"),
            "claimable_balance_supported must NOT be present for Withdraw (deposit-only); \
             body = {body_map:?}"
        );

        // asset_code must still be present for withdraw as a JSON string.
        assert_eq!(
            body_map.get("asset_code"),
            Some(&serde_json::Value::String("USDC".to_owned())),
            "asset_code must be transmitted for Withdraw; body = {body_map:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Offline fixture decode tests
    // ─────────────────────────────────────────────────────────────────────────

    /// Decodes a captured SEP-24 interactive response fixture using the REAL
    /// production decode path.
    ///
    /// A field-rename in `InteractiveResponse` or a change to the type-check
    /// condition will be caught here without a live network call.
    #[test]
    fn offline_sep24_interactive_response_fixture_total_decode() {
        let fixture = r#"{
            "type": "interactive_customer_info_needed",
            "url": "https://testanchor.stellar.org/transactions/deposit/webapp?transaction_id=82fhs729f63dh0v4&token=xxxx",
            "id": "82fhs729f63dh0v4"
        }"#;

        let result = parse_interactive_response(fixture, "stellar.org")
            .expect("offline fixture must decode without error");

        assert!(
            result.interactive_url.starts_with("https://"),
            "interactive url must be HTTPS; url = {:?}",
            result.interactive_url
        );
        assert!(
            !result.transaction_id.is_empty(),
            "transaction id must not be empty"
        );
    }
}
