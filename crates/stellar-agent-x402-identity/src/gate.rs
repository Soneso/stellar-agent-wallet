//! Counterparty-identity pre-payment gate for x402 Exact Stellar payments.
//!
//! # What this module does
//!
//! Provides [`resolve_and_verify_counterparty`], the SEP-10 counterparty-identity
//! gate that MUST run and succeed BEFORE any x402 payment is constructed.
//!
//! The gate performs five steps in order:
//!
//! 1. Fetch `https://<home_domain>/.well-known/stellar.toml` via
//!    [`stellar_agent_network::counterparty::fetch::fetch_stellar_toml`], which
//!    builds its own no-redirect + HTTPS-only + no-decompression client
//!    internally.
//! 2. Parse the body via
//!    [`stellar_agent_network::counterparty::parse_minimal_sep1`].
//! 3. Extract `WEB_AUTH_ENDPOINT` (→ [`IdentityError::WebAuthEndpointMissing`])
//!    and `SIGNING_KEY` (→ [`IdentityError::SigningKeyMissing`]).
//! 4. Assert `WEB_AUTH_ENDPOINT` host is `home_domain` or a subdomain, the
//!    **SSRF same-domain bind** (→ [`IdentityError::WebAuthEndpointHostMismatch`]).
//! 5. Run the SEP-10 ephemeral-key challenge/response via
//!    [`stellar_agent_sep10::ephemeral::auth_with_ephemeral_key`] →
//!    `Sep10Session` (→ [`IdentityError::Sep10AuthFailed`] on any failure).
//!
//! Any failure in steps 1–5 returns an [`IdentityError`] and **aborts before
//! any x402 payment is constructed**.  No `PaymentPayload`, no SAC transfer
//! auth-entry, no nonce is generated on failure.
//!
//! # No-redirect guarantee
//!
//! The production path fetches stellar.toml via
//! [`stellar_agent_network::counterparty::fetch::fetch_stellar_toml`], which
//! builds its own client configured with `redirect::Policy::none()`,
//! `https_only(true)`, `no_gzip()`, `no_brotli()`, `no_deflate()`, and
//! additionally rejects any 3xx at the status layer.  The gate does NOT accept a
//! caller-supplied `reqwest::Client` for the production toml fetch, removing the
//! foot-gun where a caller could supply an auto-follow client that silently
//! follows a 3xx to an attacker-chosen host.
//!
//! The SEP-10 client (`Sep10Client`) follows no redirect either. It takes only
//! an HTTPS endpoint on a public domain, and refuses a host name that resolves
//! to a private or reserved address.
//!
//! # SSRF same-domain bind
//!
//! The `WEB_AUTH_ENDPOINT` host is validated against `home_domain` using a
//! same-domain bind:
//!
//! ```text
//! host == home_domain || host.ends_with(&format!(".{home_domain}"))
//! ```
//!
//! The LEADING DOT prevents `evil-home_domain.com` from matching `home_domain.com`.
//! The `home_domain` itself is validated as a public FQDN (≥2 labels, not an IP,
//! valid LDH) BEFORE building the suffix pattern, providing defense-in-depth
//! against degenerate domains (e.g. `""` → `"."` that matches any host).
//!
//! # Checked authorization
//!
//! The entries above refuse the mainnet passphrase before any request.
//! [`resolve_and_verify_counterparty_authorized`] checks the same domain and
//! endpoint. It validates the SEP-10 challenge for the checked chain and
//! consumes a message authorization before signing. It returns the receipt
//! with the verified session. Both builds accept a checked testnet context.
//! A mainnet context requires `mainnet-write`.
//!
//! # Abort-before-payment contract
//!
//! This function is the ONLY entry into the x402 identity gate.  Callers MUST
//! NOT call `stellar_agent_x402::exact::create_payment` if this function returns
//! `Err(...)`.  The gate is designed to be structurally incapable of partial
//! success; every error path returns before any payment-construction state is
//! created.

use tracing::{debug, warn};
use url::Url;

use stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL;
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_core::protected::enablement::EnablementRecord;
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_network::checked::audit_readiness::AuditReadiness;
use stellar_agent_network::checked::authority::ProtectedAuthority;
use stellar_agent_network::checked::message::MessageUseReceipt;
use stellar_agent_network::checked::resolve::{
    MessageSignRequest, SorobanIntent, consume_message_sign, resolve_message_sign,
};
use stellar_agent_network::checked::{CheckedAuthorizationError, CheckedConsumer};
use stellar_agent_network::counterparty::{
    CounterpartyError,
    fetch::{fetch_stellar_toml, validate_home_domain},
    parser::parse_minimal_sep1,
    validation::{is_same_domain_or_subdomain, strip_trailing_dot},
};
use stellar_agent_network::policy_state::PersistedWindowStore;
use stellar_agent_network::quote_server_text;
use stellar_agent_network::{CheckedChain, CheckedWriteContext, Mainnet};
use stellar_agent_sep10::client::web_auth_domain_for_endpoint;
use stellar_agent_sep10::ephemeral::auth_with_ephemeral_key;
use stellar_agent_sep10::ephemeral::{complete_ephemeral_auth_authorized, prepare_ephemeral_auth};
use stellar_agent_sep10::{Sep10Client, Sep10Error};

use crate::error::{IdentityError, authority_hint};

// ─────────────────────────────────────────────────────────────────────────────
// VerifiedCounterpartySession
// ─────────────────────────────────────────────────────────────────────────────

/// Verified counterparty session produced by a successful identity gate run.
///
/// Contains the SEP-10 JWT Bearer token ready to include as the
/// `Authorization: Bearer <jwt>` HTTP companion header alongside the
/// `PAYMENT-SIGNATURE` header.
///
/// The JWT is the **HTTP-layer identity companion** to the x402 payment.  It is
/// NOT embedded in the Soroban transaction XDR, the SAC auth-entry, or the
/// payment memo; the x402 wire format (`ExactStellarPayloadV2 = { transaction }`)
/// has no identity slot.  The payer (wallet) returns both to the MCP host:
///
/// - `PAYMENT-SIGNATURE` header ← the x402 `PaymentPayload` (from `create_payment`)
/// - `Authorization: Bearer <jwt>` ← `VerifiedCounterpartySession.jwt` (from this fn)
pub struct VerifiedCounterpartySession {
    /// The SEP-10 JWT Bearer token.
    ///
    /// This is the `Authorization: Bearer <jwt>` value to include alongside
    /// the `PAYMENT-SIGNATURE` header in the HTTP request to the x402-protected
    /// resource.
    ///
    /// # Security
    ///
    /// NEVER log this value.  JWT material must not appear in structured logs,
    /// error messages, or trace spans.  The field is intentionally not
    /// `Debug`-printed in a way that exposes content.
    pub jwt: String,

    /// The `sub` (subject) claim from the SEP-10 JWT.
    ///
    /// This is the G-strkey of the ephemeral account used for the SEP-10
    /// challenge.  The ephemeral key is not the payment signer and is not
    /// persisted beyond this session.
    pub sub: String,

    /// The operator-supplied home domain, echoed back for operator display.
    ///
    /// Surfaced in the MCP tool output so the operator can inspect which domain
    /// was verified before approving the payment.
    pub home_domain: String,

    /// The verified home-domain's self-declared `ACCOUNTS` list from
    /// `stellar.toml`.
    ///
    /// These are the raw `ACCOUNTS` strings as declared in the home domain's
    /// `stellar.toml` (not re-validated as G-strkeys by this crate).  The list
    /// is populated from
    /// [`stellar_agent_network::counterparty::parser::MinimalSep1::accounts`]
    /// after a successful parse.
    ///
    /// # Semantics
    ///
    /// - **Non-empty**: the verified domain declared at least one account.
    ///   Comparing `payTo` against this list gives a best-effort anchoring
    ///   signal.
    /// - **Empty**: the domain's `stellar.toml` omitted the `ACCOUNTS` field
    ///   or declared an empty array.  Anchoring is "unknown", because absence does
    ///   NOT mean the destination is unowned by the domain; SEP-1 `ACCOUNTS`
    ///   does not reliably enumerate SAC payment destinations.
    ///
    /// # Security
    ///
    /// These strings are publicly declared by the home domain in a
    /// publicly-readable `stellar.toml`.  They are NOT secret.  They MAY be
    /// shown in operator-facing output.
    pub accounts: Vec<String>,
}

impl std::fmt::Debug for VerifiedCounterpartySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // jwt: first-8-last-8 redaction (JWT material must not appear in logs
        // or debug output).
        // accounts: G-strkeys are public per SEP-1; rendered as count to keep
        // debug output stable regardless of how many entries the domain declares.
        f.debug_struct("VerifiedCounterpartySession")
            .field("jwt", &redact_jwt_for_debug(&self.jwt))
            .field("sub", &self.sub)
            .field("home_domain", &self.home_domain)
            .field("accounts_count", &self.accounts.len())
            .finish()
    }
}

/// Characters revealed at each end of a JWT in `Debug` output.
const JWT_DEBUG_EDGE_CHARS: usize = 8;

/// Maximum JWT length (in characters) that is fully redacted in `Debug` output
/// so the hidden middle is always strictly longer than the `2 * JWT_DEBUG_EDGE_CHARS`
/// (16) revealed characters (`4 * JWT_DEBUG_EDGE_CHARS = 32`).
const JWT_DEBUG_MIN_LEN: usize = JWT_DEBUG_EDGE_CHARS * 4;

fn redact_jwt_for_debug(jwt: &str) -> String {
    // chars()-based slicing so `Debug` never panics on a non-ASCII value. The
    // first-8-last-8 form is shown only when the hidden middle is strictly
    // larger than the 16 revealed characters; values of 32 characters or fewer
    // are fully redacted so a short token never reveals most of itself.
    let char_count = jwt.chars().count();
    if char_count <= JWT_DEBUG_MIN_LEN {
        return "<redacted>".to_owned();
    }
    let first: String = jwt.chars().take(JWT_DEBUG_EDGE_CHARS).collect();
    let last: String = jwt
        .chars()
        .rev()
        .take(JWT_DEBUG_EDGE_CHARS)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{first}...{last}")
}

// ─────────────────────────────────────────────────────────────────────────────
// resolve_and_verify_counterparty (production entry point)
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the SEP-10 counterparty-identity gate for an x402 payment.
///
/// Resolves `home_domain` → `stellar.toml` → `WEB_AUTH_ENDPOINT` + `SIGNING_KEY`
/// → SSRF same-domain bind → ephemeral SEP-10 challenge/response → JWT.
///
/// Any failure **aborts before any x402 payment is constructed**, so no
/// `PaymentPayload` or SAC auth-entry is built on an error return.
///
/// # Client construction
///
/// The stellar.toml fetch goes through
/// [`stellar_agent_network::counterparty::fetch::fetch_stellar_toml`], which
/// builds a per-request HTTPS-only, no-redirect, no-decompression client
/// pinned to egress-filtered addresses (a DNS-rebinding + SSRF egress defense).
/// The gate does NOT accept a caller-supplied `reqwest::Client`, preventing a
/// silent 3xx-follow to an attacker-chosen host.  The SEP-10 client is also
/// built internally with `https_only(true)`.
///
/// # Arguments
///
/// - `home_domain`: the operator-supplied home domain for the x402-protected
///   resource.  Must be a valid lowercase LDH public FQDN; an invalid domain
///   returns [`IdentityError::HomeDomainInvalid`] before any network I/O.
/// - `network_passphrase`: Stellar network passphrase; passed to the
///   [`Sep10Client`] for challenge validation and signature-payload construction.
///
/// # Return
///
/// [`VerifiedCounterpartySession`] on success:
/// - `jwt`: the SEP-10 Bearer token, ready for `Authorization: Bearer <jwt>`.
/// - `sub`: the G-strkey of the ephemeral account (for operator display).
/// - `home_domain`: echoed from the input for operator display.
/// - `accounts`: the raw `ACCOUNTS` strings from the home domain's
///   `stellar.toml`; empty when the field is absent.
///
/// # Errors
///
/// - [`IdentityError::HomeDomainInvalid`]: `home_domain` fails LDH / ASCII /
///   length validation (caller-input error; no I/O attempted).
/// - [`IdentityError::HomeDomainUnresolvable`]: HTTPS GET to `stellar.toml`
///   failed (DNS, TCP, TLS, redirect, or non-2xx response).
/// - [`IdentityError::TomlFetchFailed`]: `stellar.toml` body could not be
///   parsed as valid SEP-1 TOML.
/// - [`IdentityError::WebAuthEndpointMissing`]: `WEB_AUTH_ENDPOINT` is absent
///   from the parsed `stellar.toml`.
/// - [`IdentityError::SigningKeyMissing`]: `SIGNING_KEY` is absent from the
///   parsed `stellar.toml`.
/// - [`IdentityError::WebAuthEndpointHostMismatch`]: the `WEB_AUTH_ENDPOINT`
///   host is not `home_domain` or a subdomain of it (SSRF same-domain bind
///   rejected).
/// - [`IdentityError::Sep10AuthFailed`]: the SEP-10 challenge/response cycle
///   failed (server signature mismatch, HTTP error, JWT parse failure, etc.).
/// - [`IdentityError::MainnetSigningForbidden`]: `network_passphrase` is the
///   mainnet passphrase; nothing is fetched. A mainnet counterparty is
///   verified through `resolve_and_verify_counterparty_authorized`
///   with a checked mainnet context.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_x402_identity::gate::resolve_and_verify_counterparty;
///
/// # async fn example() -> Result<(), stellar_agent_x402_identity::IdentityError> {
/// let session = resolve_and_verify_counterparty(
///     "testanchor.stellar.org",
///     "Test SDF Network ; September 2015",
/// ).await?;
/// // Use session.jwt as Authorization: Bearer <jwt>
/// assert!(!session.jwt.is_empty());
/// assert_eq!(session.home_domain, "testanchor.stellar.org");
/// # Ok(())
/// # }
/// ```
pub async fn resolve_and_verify_counterparty(
    home_domain: &str,
    network_passphrase: &str,
) -> Result<VerifiedCounterpartySession, IdentityError> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(mainnet_signing_forbidden());
    }
    // The production path fetches stellar.toml via `fetch_stellar_toml`, which
    // builds its own no-redirect / HTTPS-only client internally; no caller-side
    // client is needed.
    let resolved = resolve_web_auth(home_domain).await?;
    complete_gate(home_domain, resolved, Sep10Client::new(network_passphrase)).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Test seam (only available under test or test-helpers feature)
// ─────────────────────────────────────────────────────────────────────────────

/// Bundled transport overrides for the test-seam gate entries.
#[cfg(any(test, feature = "test-helpers"))]
struct TestTransport<'a> {
    http: &'a reqwest::Client,
    toml_base_url: &'a str,
    web_auth_endpoint_override: Option<&'a str>,
}

/// Test seam: runs the full gate against explicit base URLs instead of
/// synthesizing `https://{home_domain}/...`.
///
/// This allows wiremock servers (which use plain HTTP on `127.0.0.1:PORT`,
/// a domain that fails the production LDH validator) to drive the gate
/// end-to-end through all five steps including the SEP-10 challenge/response.
///
/// **Production code MUST NOT call this function.**  The production path is
/// always [`resolve_and_verify_counterparty`].
///
/// # Arguments
///
/// - `home_domain`: the logical home domain used for SSRF same-domain bind
///   checking and the SEP-10 `home_domain` parameter.  Does NOT need to be a
///   valid LDH FQDN in test mode (LDH validation is bypassed).
/// - `network_passphrase`: Stellar network passphrase.
/// - `toml_base_url`: the base URL to fetch stellar.toml from (e.g.
///   `http://127.0.0.1:PORT`); the gate appends `/.well-known/stellar.toml`.
/// - `http`: caller-supplied `reqwest::Client` (allows HTTP for wiremock).
/// - `web_auth_override`: optional override for the WEB_AUTH_ENDPOINT parsed
///   from stellar.toml.  When `Some(url)`, the gate uses this URL for the
///   SEP-10 challenge instead of the TOML's `WEB_AUTH_ENDPOINT`.  This allows
///   tests to serve `https://...` in the TOML (passing parser validation) while
///   actually connecting to a plain-HTTP wiremock endpoint.  When `None`, the
///   TOML's `WEB_AUTH_ENDPOINT` is used as-is.
///
/// # Errors
///
/// Same variants as [`resolve_and_verify_counterparty`], except:
/// - `HomeDomainInvalid` is NOT returned (LDH check bypassed).
///
/// The mainnet passphrase is refused with
/// [`IdentityError::MainnetSigningForbidden`] before any request.
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub async fn resolve_and_verify_counterparty_at(
    home_domain: &str,
    network_passphrase: &str,
    toml_base_url: &str,
    http: &reqwest::Client,
    web_auth_override: Option<&str>,
) -> Result<VerifiedCounterpartySession, IdentityError> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(mainnet_signing_forbidden());
    }
    let resolved = resolve_web_auth_at(
        home_domain,
        TestTransport {
            http,
            toml_base_url,
            web_auth_endpoint_override: web_auth_override,
        },
    )
    .await?;
    let sep10_client = Sep10Client::new_for_unit_test(network_passphrase);
    complete_gate(home_domain, resolved, sep10_client).await
}

// ─────────────────────────────────────────────────────────────────────────────
// complete_gate (shared implementation)
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the SEP-10 ephemeral-key challenge/response with the resolved endpoint
/// and client for the entries that never sign on mainnet.
async fn complete_gate(
    home_domain: &str,
    resolved: ResolvedWebAuth,
    sep10_client: Sep10Client,
) -> Result<VerifiedCounterpartySession, IdentityError> {
    let web_auth_endpoint = resolved.web_auth_endpoint;

    debug!(
        authority = %authority_hint(&web_auth_endpoint),
        home_domain = %home_domain,
        "x402-identity: starting SEP-10 ephemeral auth",
    );

    // The SEP-10 exchange runs the documented steps of auth_with_ephemeral_key.
    let session = auth_with_ephemeral_key(
        &sep10_client,
        &web_auth_endpoint,
        home_domain,
        &resolved.signing_key,
        None, // web_auth_domain: default to the endpoint host
    )
    .await
    .map_err(|e| sep10_identity_error(&e, &web_auth_endpoint, home_domain))?;

    debug!(
        home_domain = %home_domain,
        // The session JWT is never logged.
        "x402-identity: SEP-10 auth succeeded; JWT obtained",
    );

    Ok(VerifiedCounterpartySession {
        jwt: session.jwt.clone(),
        sub: session.sub.clone(),
        home_domain: home_domain.to_owned(),
        // The verified domain's declared accounts, for the payTo anchoring
        // checks; empty when the stellar.toml omits ACCOUNTS.
        accounts: resolved.accounts,
    })
}

/// The web auth endpoint, server signing key and declared accounts that the
/// stellar.toml of a home domain names, after the same-domain bind.
struct ResolvedWebAuth {
    /// The endpoint the SEP-10 requests go to: the TOML's
    /// `WEB_AUTH_ENDPOINT`, or the test seam's override after the bind.
    web_auth_endpoint: String,
    /// The TOML's `SIGNING_KEY`.
    signing_key: String,
    /// The TOML's `ACCOUNTS`.
    accounts: Vec<String>,
}

/// Fetches and parses the stellar.toml of `home_domain`, reads
/// `WEB_AUTH_ENDPOINT` and `SIGNING_KEY`, and binds the endpoint to the home
/// domain.
///
/// Synthesizes `https://{home_domain}/.well-known/stellar.toml` and validates
/// `home_domain` as a valid LDH FQDN first.
async fn resolve_web_auth(home_domain: &str) -> Result<ResolvedWebAuth, IdentityError> {
    // Production path: validate home_domain as LDH FQDN, then use
    // fetch_stellar_toml (which enforces HTTPS + no-redirect + cap). The
    // validation runs before the authority exists, so no event below
    // holds a refused domain.
    validate_home_domain(home_domain).map_err(|e| match e {
        CounterpartyError::HomeDomainInvalid { detail } => {
            IdentityError::HomeDomainInvalid { detail }
        }
        _ => IdentityError::HomeDomainInvalid {
            detail: "home_domain must be a valid domain name".to_owned(),
        },
    })?;
    let toml_url = format!("https://{home_domain}/.well-known/stellar.toml");
    let auth = authority_hint(&toml_url);

    debug!(authority = %auth, "x402-identity: fetching stellar.toml");

    let body = fetch_stellar_toml(home_domain).await.map_err(|e| {
        warn!(authority = %auth, "x402-identity: stellar.toml fetch failed");
        fetch_refusal(&auth, &e)
    })?;

    let resolved = parse_web_auth_toml(home_domain, &body, &auth)?;
    validate_web_auth_endpoint_host(&resolved.web_auth_endpoint, home_domain)?;
    Ok(resolved)
}

/// The refusal for the stellar.toml at `authority` whose fetch failed with
/// `error`.
fn fetch_refusal(authority: &str, error: &CounterpartyError) -> IdentityError {
    match error {
        // FetchFailed = network / HTTP error → reachability failure.
        CounterpartyError::FetchFailed { .. } => IdentityError::HomeDomainUnresolvable {
            authority: authority.to_owned(),
            reason: error.quoted_cause(),
        },
        // Forward-compatibility fallback: `CounterpartyError` is
        // `#[non_exhaustive]`. `resolve_web_auth` validates the domain first,
        // so `fetch_stellar_toml` only produces `FetchFailed` here; any
        // other variant maps to a fetch failure with a fixed reason, so no
        // text of an unknown variant is relayed.
        _ => IdentityError::TomlFetchFailed {
            authority: authority.to_owned(),
            reason: "unexpected stellar.toml failure".to_owned(),
        },
    }
}

/// Test-seam variant of [`resolve_web_auth`]: fetches stellar.toml from
/// `transport.toml_base_url`, bypasses LDH validation, strips any port from
/// `home_domain` during the bind check, and applies
/// `transport.web_auth_endpoint_override` after the bind passes.
#[cfg(any(test, feature = "test-helpers"))]
async fn resolve_web_auth_at(
    home_domain: &str,
    transport: TestTransport<'_>,
) -> Result<ResolvedWebAuth, IdentityError> {
    let toml_url = format!("{}/.well-known/stellar.toml", transport.toml_base_url);
    let auth = authority_hint(&toml_url);
    debug!(authority = %auth, "x402-identity[test]: fetching stellar.toml at override URL");

    // Manually fetch from the override URL (not via fetch_stellar_toml which
    // enforces LDH validation and `https://` prefix). This test-only path
    // intentionally OMITS the `text/*` content-type check + 64 KiB body cap
    // that fetch_stellar_toml enforces on the production path. Those
    // fetch-layer invariants are owned + tested in `stellar-agent-network`;
    // this seam exists only to exercise the gate orchestration.
    let resp = transport.http.get(&toml_url).send().await.map_err(|_e| {
        warn!(authority = %auth, "x402-identity[test]: stellar.toml fetch failed");
        IdentityError::HomeDomainUnresolvable {
            authority: auth.clone(),
            reason: "the request failed".to_owned(),
        }
    })?;

    if !resp.status().is_success() {
        warn!(authority = %auth, status = %resp.status(), "x402-identity[test]: non-200 stellar.toml");
        return Err(IdentityError::HomeDomainUnresolvable {
            authority: auth.clone(),
            reason: format!("HTTP {}", resp.status().as_u16()),
        });
    }

    let body = resp
        .text()
        .await
        .map_err(|_| IdentityError::TomlFetchFailed {
            authority: auth.clone(),
            reason: "body read failed".to_owned(),
        })?;

    let mut resolved = parse_web_auth_toml(home_domain, &body, &auth)?;
    // The bind ALWAYS checks the TOML's WEB_AUTH_ENDPOINT (not the override),
    // so the test seam's SSRF tests still catch mismatches from the TOML value.
    validate_web_auth_endpoint_host_against(
        &resolved.web_auth_endpoint,
        home_domain,
        strip_port(home_domain),
    )?;
    if let Some(override_endpoint) = transport.web_auth_endpoint_override {
        resolved.web_auth_endpoint = override_endpoint.to_owned();
    }
    Ok(resolved)
}

/// Parses `body` as SEP-1 TOML and extracts `WEB_AUTH_ENDPOINT`, `SIGNING_KEY`,
/// and `ACCOUNTS`.
fn parse_web_auth_toml(
    home_domain: &str,
    body: &str,
    toml_authority: &str,
) -> Result<ResolvedWebAuth, IdentityError> {
    // Every parse error goes through the same quote: a TOML syntax error
    // carries only its line and column, and the other variants name the field
    // or the rule a value breaks without the value. The quote escapes and
    // bounds the text all the same, so the reason stays safe to render.
    let sep1 = parse_minimal_sep1(body).map_err(|e| {
        warn!(authority = %toml_authority, "x402-identity: stellar.toml parse failed");
        IdentityError::TomlFetchFailed {
            authority: toml_authority.to_owned(),
            reason: e.quoted_cause(),
        }
    })?;

    let sep1_accounts = sep1.accounts;

    let web_auth_endpoint = sep1.web_auth_endpoint.ok_or_else(|| {
        warn!(home_domain = %home_domain, "x402-identity: stellar.toml missing WEB_AUTH_ENDPOINT");
        IdentityError::WebAuthEndpointMissing {
            home_domain: home_domain.to_owned(),
        }
    })?;

    let signing_key = sep1.signing_key.ok_or_else(|| {
        warn!(home_domain = %home_domain, "x402-identity: stellar.toml missing SIGNING_KEY");
        IdentityError::SigningKeyMissing {
            home_domain: home_domain.to_owned(),
        }
    })?;

    Ok(ResolvedWebAuth {
        web_auth_endpoint,
        signing_key,
        accounts: sep1_accounts,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Authorized counterparty verification
// ─────────────────────────────────────────────────────────────────────────────

/// These inputs authorize the SEP-10 challenge for an authenticated payment.
/// The authority must cover both the payment intent and the home domain.
pub struct CheckedIdentityInputs<'a, C: CheckedChain = Mainnet> {
    /// The operation whose approval authorizes the message mint.
    pub approval_operation: Option<stellar_agent_network::policy_state::OperationId>,
    /// The checked context supplies the SEP-10 passphrase.
    pub context: &'a CheckedWriteContext<C>,
    /// The authenticated payment intent the authority covers.
    pub intent: &'a SorobanIntent<'a>,
    /// The verified policy must cover the checked chain.
    pub policy: &'a VerifiedPolicy,
    /// The verified enablement.
    pub enablement: &'a EnablementRecord,
    /// The authority of the authenticated payment.
    pub authority: &'a ProtectedAuthority<'a>,
    /// The audit readiness, consumed by the message resolution.
    pub audit: AuditReadiness,
    /// The window store holding the authorization ledger.
    pub store: &'a PersistedWindowStore,
}

impl<C: CheckedChain> std::fmt::Debug for CheckedIdentityInputs<'_, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedIdentityInputs")
            .field("profile", &self.context.profile_name())
            .finish_non_exhaustive()
    }
}

/// This session includes the receipt for the consumed message authorization.
/// Call [`Self::into_parts`] and pass the receipt to the payment on the same chain.
pub struct CheckedCounterpartySession<C: CheckedChain = Mainnet> {
    session: VerifiedCounterpartySession,
    receipt: MessageUseReceipt<C>,
}

impl<C: CheckedChain> CheckedCounterpartySession<C> {
    /// The verified session and the message receipt.
    #[must_use]
    pub fn into_parts(self) -> (VerifiedCounterpartySession, MessageUseReceipt<C>) {
        (self.session, self.receipt)
    }
}

impl<C: CheckedChain> std::fmt::Debug for CheckedCounterpartySession<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedCounterpartySession")
            .field("session", &self.session)
            .field("receipt", &self.receipt)
            .finish()
    }
}

/// This function verifies the counterparty on the checked chain.
/// It consumes the message authorization before signing the SEP-10 challenge.
///
/// The steps run in this order:
///
/// 1. Fetch the stellar.toml of `home_domain` over the production fetch.
/// 2. Parse it and read `WEB_AUTH_ENDPOINT` and `SIGNING_KEY`.
/// 3. Bind the endpoint to the home domain.
/// 4. Derive the web auth domain from the endpoint with
///    [`web_auth_domain_for_endpoint`].
/// 5. Build the SEP-10 client on the context's passphrase.
/// 6. Prepare the ephemeral authentication with [`prepare_ephemeral_auth`],
///    which refuses a challenge for another account or with a memo before
///    anything is authorized.
/// 7. Refuse a challenge that left its time bounds since its fetch.
/// 8. Resolve the message authorization of the prepared message facts for
///    the authenticated payment with [`resolve_message_sign`].
/// 9. Consume it with [`consume_message_sign`].
/// 10. Sign and submit the challenge with
///     [`complete_ephemeral_auth_authorized`] under the receipt, which checks
///     the challenge's time bounds again before the signature.
///
/// The Message authorization is consumed before the SEP-10 signature.
///
/// A failure before step 8 leaves the authorization ledger untouched and the
/// approval unspent. A refused resolution writes no record. A refused
/// consume bypasses cleanup for profile, chain, claim-store and unknown-record
/// refusals. Other refusals attempt invalidation; settled records stay settled
/// and legitimate expiry maintenance may commit. Cleanup failure preserves the
/// primary refusal and an open record's original expiry. A failure
/// at step 10 leaves the record `Used`: the approval is spent and the
/// operator approves again.
///
/// The ordinary entries refuse a mainnet passphrase in every build.
///
/// # Errors
///
/// - Every [`IdentityError`] of [`resolve_and_verify_counterparty`] for the
///   resolution, the bind and the SEP-10 exchange.
/// - [`IdentityError::ProtectedAuthorizationRefused`] when the message
///   authorization is refused at its resolution or consume, the authorization
///   clock is unavailable, or the completion refuses before its submission.
/// - [`IdentityError::MainnetSigningForbidden`] when the authorization
///   reports `FeatureDisabled`, which maps to the signing refusal.
///
/// # Panics
///
/// Never panics.
pub async fn resolve_and_verify_counterparty_authorized<C: CheckedChain>(
    home_domain: &str,
    inputs: CheckedIdentityInputs<'_, C>,
) -> Result<CheckedCounterpartySession<C>, IdentityError> {
    let resolved = resolve_web_auth(home_domain).await?;
    let client = Sep10Client::new(inputs.context.network_passphrase());
    complete_authorized_gate(home_domain, resolved, client, inputs).await
}

/// Test seam of [`resolve_and_verify_counterparty_authorized`]: the
/// stellar.toml at `toml_base_url` over `http`, and the SEP-10 requests to
/// `web_auth_override` after the bind, as
/// [`resolve_and_verify_counterparty_at`] replaces them.
///
/// The seam replaces the transport only: the prepare step, the message
/// resolution and consume, and the authorized signature run unchanged.
///
/// # Errors
///
/// Those of [`resolve_and_verify_counterparty_authorized`], except
/// `HomeDomainInvalid` (the LDH check is bypassed).
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub async fn resolve_and_verify_counterparty_authorized_at<C: CheckedChain>(
    home_domain: &str,
    toml_base_url: &str,
    http: &reqwest::Client,
    web_auth_override: Option<&str>,
    inputs: CheckedIdentityInputs<'_, C>,
) -> Result<CheckedCounterpartySession<C>, IdentityError> {
    let resolved = resolve_web_auth_at(
        home_domain,
        TestTransport {
            http,
            toml_base_url,
            web_auth_endpoint_override: web_auth_override,
        },
    )
    .await?;
    let client = Sep10Client::new_for_unit_test(inputs.context.network_passphrase());
    complete_authorized_gate(home_domain, resolved, client, inputs).await
}

/// This function completes authentication after discovery through `stellar.toml`.
async fn complete_authorized_gate<C: CheckedChain>(
    home_domain: &str,
    resolved: ResolvedWebAuth,
    client: Sep10Client,
    inputs: CheckedIdentityInputs<'_, C>,
) -> Result<CheckedCounterpartySession<C>, IdentityError> {
    let web_auth_endpoint = resolved.web_auth_endpoint;
    let sep10_failure = |e: Sep10Error| sep10_identity_error(&e, &web_auth_endpoint, home_domain);
    let web_auth_domain =
        web_auth_domain_for_endpoint(&web_auth_endpoint).map_err(sep10_failure)?;

    debug!(
        authority = %authority_hint(&web_auth_endpoint),
        home_domain = %home_domain,
        "x402-identity: starting authorized SEP-10 ephemeral auth",
    );

    let prepared = prepare_ephemeral_auth(
        &client,
        &web_auth_endpoint,
        home_domain,
        &resolved.signing_key,
        &web_auth_domain,
    )
    .await
    .map_err(sep10_failure)?;
    let message = prepared.message_facts();
    // The steps below use up the approval, so a challenge outside its time
    // bounds refuses before them.
    let now_ms = stellar_agent_network::clock::now_ms().map_err(|error| {
        warn!(%error, "x402-identity: the authorization clock is unavailable");
        IdentityError::ProtectedAuthorizationRefused
    })?;
    prepared.check_time(now_ms / 1_000).map_err(sep10_failure)?;
    let authorization = resolve_message_sign(MessageSignRequest {
        approval_operation: inputs.approval_operation,
        context: inputs.context,
        consumer: CheckedConsumer::X402Authenticated,
        intent: inputs.intent,
        message: &message,
        policy: inputs.policy,
        enablement: inputs.enablement,
        authority: inputs.authority,
        audit: inputs.audit,
        store: inputs.store,
    })
    .map_err(|error| authorization_identity_error(&error))?;
    let receipt = consume_message_sign(inputs.context, authorization, inputs.store)
        .map_err(|error| authorization_identity_error(&error))?;
    let session = complete_ephemeral_auth_authorized(
        &client,
        prepared,
        CheckedConsumer::X402Authenticated,
        &receipt,
    )
    .await
    .map_err(sep10_failure)?;

    debug!(
        home_domain = %home_domain,
        // The session JWT is never logged.
        "x402-identity: authorized SEP-10 auth succeeded; JWT obtained",
    );

    Ok(CheckedCounterpartySession {
        session: VerifiedCounterpartySession {
            jwt: session.jwt.clone(),
            sub: session.sub.clone(),
            home_domain: home_domain.to_owned(),
            accounts: resolved.accounts,
        },
        receipt,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Signing and authorization errors
// ─────────────────────────────────────────────────────────────────────────────

/// The refusal of an entry that never signs on mainnet.
fn mainnet_signing_forbidden() -> IdentityError {
    IdentityError::MainnetSigningForbidden {
        detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
    }
}

/// The [`IdentityError`] of a failed SEP-10 step against `web_auth_endpoint`.
///
/// The two mainnet errors keep their meaning; every other error is a failed
/// SEP-10 exchange, logged at warn and reported with
/// [`sep10_failure_reason`].
fn sep10_identity_error(
    error: &Sep10Error,
    web_auth_endpoint: &str,
    home_domain: &str,
) -> IdentityError {
    match error {
        Sep10Error::MainnetSigningForbidden { .. } => mainnet_signing_forbidden(),
        Sep10Error::ProtectedAuthorizationRefused => IdentityError::ProtectedAuthorizationRefused,
        other => {
            // The reason quotes the failure and names the endpoint by host and port.
            warn!(
                authority = %authority_hint(web_auth_endpoint),
                home_domain = %home_domain,
                "x402-identity: SEP-10 auth failed",
            );
            let (source, posted) = match other {
                Sep10Error::ChallengePosted(inner) => (inner.as_ref(), true),
                other => (other, false),
            };
            IdentityError::Sep10AuthFailed {
                posted,
                reason: sep10_failure_reason(source, web_auth_endpoint),
            }
        }
    }
}

/// The [`IdentityError`] of a refused message authorization.
///
/// `FeatureDisabled` maps to the signing refusal. A refused precondition,
/// already logged where it was refused, is the generic refusal, which names
/// none; a policy denial, which the message resolver never returns, is
/// refused the same way.
fn authorization_identity_error(error: &CheckedAuthorizationError) -> IdentityError {
    match error {
        CheckedAuthorizationError::FeatureDisabled => mainnet_signing_forbidden(),
        // Refused, PolicyDenied, and any later variant fail closed.
        _ => IdentityError::ProtectedAuthorizationRefused,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SEP-10 failure reason
// ─────────────────────────────────────────────────────────────────────────────

/// The [`IdentityError::Sep10AuthFailed`] reason for a failed SEP-10 exchange
/// with `web_auth_endpoint`.
///
/// A [`Sep10Error::JwtParseError`] can carry decoded token text, so it gets a
/// fixed text. Every other variant is quoted with [`quote_server_text`], which
/// escapes and bounds whatever server text a challenge check names. Both end
/// with the endpoint's host and port, never its path or query.
fn sep10_failure_reason(error: &Sep10Error, web_auth_endpoint: &str) -> String {
    let failure = match error {
        Sep10Error::JwtParseError { .. } => {
            "the web-auth answer does not parse as a SEP-10 challenge or token".to_owned()
        }
        other => quote_server_text(&other.to_string()),
    };
    format!(
        "{failure} (authority: {})",
        authority_hint(web_auth_endpoint)
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// SSRF same-domain bind helper
// ─────────────────────────────────────────────────────────────────────────────

/// Strips the port from a host-or-host:port string.
///
/// Returns the host portion only (`"example.com"` from `"example.com"`,
/// `"127.0.0.1"` from `"127.0.0.1:8080"`).  If there is no `:`, returns the
/// input unchanged.  Used by the test seam to normalize `home_domain` before
/// comparing against the URL's `host_str()` (which never includes the port).
#[cfg(any(test, feature = "test-helpers"))]
fn strip_port(host_and_maybe_port: &str) -> &str {
    // IPv6 addresses are already handled by the URL parser (they appear as [::1]
    // in host_str(), not "::1:PORT").  For the test seam a simple rfind(':') is
    // sufficient because its home_domain is a DNS name or "127.0.0.1:PORT".
    if let Some(colon_pos) = host_and_maybe_port.rfind(':') {
        let after = &host_and_maybe_port[colon_pos + 1..];
        // Only treat as port if everything after the colon is ASCII digits.
        if !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit()) {
            return &host_and_maybe_port[..colon_pos];
        }
    }
    host_and_maybe_port
}

/// Validates that `web_auth_endpoint` host is `home_domain` or a subdomain.
///
/// The `WEB_AUTH_ENDPOINT` is resolved from `stellar.toml`, which is
/// attacker-influenced; a malicious operator could set `WEB_AUTH_ENDPOINT` to
/// an arbitrary host.  The bind prevents SSRF by requiring the endpoint host
/// to be the same registrable domain as `home_domain` or a subdomain.
///
/// # Bind logic
///
/// Delegates to
/// [`stellar_agent_network::counterparty::validation::is_same_domain_or_subdomain`],
/// which requires a leading-dot subdomain match when `home_domain` is a public
/// FQDN and falls back to an exact host match otherwise.
///
/// # Errors
///
/// - [`IdentityError::WebAuthEndpointHostMismatch`] when the host does not
///   match (including when the URL is unparseable or has no host).
///
/// # Panics
///
/// Never panics.
fn validate_web_auth_endpoint_host(
    web_auth_endpoint: &str,
    home_domain: &str,
) -> Result<(), IdentityError> {
    validate_web_auth_endpoint_host_against(web_auth_endpoint, home_domain, home_domain)
}

fn validate_web_auth_endpoint_host_against(
    web_auth_endpoint: &str,
    home_domain: &str,
    bind_host: &str,
) -> Result<(), IdentityError> {
    let parsed =
        Url::parse(web_auth_endpoint).map_err(|_| IdentityError::WebAuthEndpointHostMismatch {
            endpoint_host: "<unparseable>".to_owned(),
            home_domain: home_domain.to_owned(),
        })?;

    let host = parsed
        .host_str()
        .ok_or_else(|| IdentityError::WebAuthEndpointHostMismatch {
            endpoint_host: "<no-host>".to_owned(),
            home_domain: home_domain.to_owned(),
        })?;

    // Strip trailing dot (RFC 1034 fully-qualified form) before comparison.
    let host = strip_trailing_dot(host);

    if !is_same_domain_or_subdomain(host, bind_host) {
        return Err(IdentityError::WebAuthEndpointHostMismatch {
            endpoint_host: host.to_owned(),
            home_domain: home_domain.to_owned(),
        });
    }

    Ok(())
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

    /// A challenge check that names server text has it escaped inside the
    /// quotes, followed by the endpoint's host and port; a token that does not
    /// parse gets the fixed text.
    #[test]
    fn sep10_failure_reason_escapes_and_names_the_authority() {
        let endpoint = "https://auth.example.com:8443/auth/PATHSECRET?tok=QSECRET";
        let mismatch = Sep10Error::WebAuthDomainMismatch {
            found: "\u{e9}vil.example\u{1b}[2J".to_owned(),
            expected: "auth.example.com".to_owned(),
        };
        let reason = sep10_failure_reason(&mismatch, endpoint);
        assert!(reason.starts_with('"'), "{reason}");
        // The variant renders `found` with `Debug`, which writes ESC as
        // `\u{1b}`; the quote escapes that backslash and the non-ASCII `é`.
        assert!(
            reason.contains(r#"found \"\u{00e9}vil.example\\u{1b}[2J\""#),
            "{reason}"
        );
        assert!(
            reason.ends_with("\" (authority: auth.example.com:8443)"),
            "{reason}"
        );
        for leaked in ["\u{e9}", "\u{1b}", "PATHSECRET", "QSECRET", "/auth"] {
            assert!(!reason.contains(leaked), "{leaked:?}: {reason}");
        }

        let unparsed = Sep10Error::JwtParseError {
            detail: "malformed memo in sub claim: \"SECRETSUB\"".to_owned(),
        };
        assert_eq!(
            sep10_failure_reason(&unparsed, endpoint),
            "the web-auth answer does not parse as a SEP-10 challenge or token \
             (authority: auth.example.com:8443)"
        );
    }

    /// A failed fetch and a file that does not parse each name their cause next
    /// to the authority.
    #[test]
    fn a_failed_toml_fetch_or_parse_names_its_cause() {
        for detail in ["fetch timed out", "unexpected HTTP status 404"] {
            let error = CounterpartyError::FetchFailed {
                detail: detail.to_owned(),
                transient: false,
            };
            assert_eq!(
                fetch_refusal("example.com", &error).to_string(),
                format!(
                    "x402-identity: home domain unreachable: stellar.toml fetch failed \
                     (authority: example.com): \"{detail}\""
                )
            );
        }
        for field in ["SIGNING_KEY", "WEB_AUTH_ENDPOINT"] {
            let error = parse_web_auth_toml("example.com", &format!("{field} = 1"), "example.com")
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                format!(
                    "x402-identity: stellar.toml parse failed (authority: example.com): \
                     \"{field}: must be a string\""
                )
            );
        }
    }

    #[test]
    fn debug_redacts_jwt() {
        assert_eq!(JWT_DEBUG_EDGE_CHARS, 8);
        assert_eq!(JWT_DEBUG_MIN_LEN, 32);
        let jwt = "header123.payload-middle-secret.signature789".to_owned();
        let session = VerifiedCounterpartySession {
            jwt: jwt.clone(),
            sub: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            home_domain: "example.com".to_owned(),
            accounts: vec![],
        };
        let debug = format!("{session:?}");

        assert!(!debug.contains(&jwt), "Debug must not expose full JWT");
        assert!(
            !debug.contains(&jwt[JWT_DEBUG_EDGE_CHARS..jwt.len() - JWT_DEBUG_EDGE_CHARS]),
            "Debug must not expose JWT middle segment: {debug}"
        );
        assert!(
            debug.contains("header12...ature789"),
            "Debug must include first-8-last-8 JWT marker: {debug}"
        );
        assert!(debug.contains("example.com"));
    }

    /// `VerifiedCounterpartySession::accounts` is populated when constructed
    /// with a non-empty list.
    #[test]
    fn session_carries_accounts_field() {
        let accounts = vec![
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI".to_owned(),
        ];
        let session = VerifiedCounterpartySession {
            jwt: "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJHQSJ9.sig".to_owned(),
            sub: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            home_domain: "example.com".to_owned(),
            accounts: accounts.clone(),
        };
        assert_eq!(
            session.accounts, accounts,
            "session.accounts must carry the declared accounts"
        );
    }

    /// `VerifiedCounterpartySession::accounts` is an empty Vec when the domain
    /// declares no accounts.
    #[test]
    fn session_accounts_empty_when_none_declared() {
        let session = VerifiedCounterpartySession {
            jwt: "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJHQSJ9.sig".to_owned(),
            sub: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            home_domain: "example.com".to_owned(),
            accounts: vec![],
        };
        assert!(
            session.accounts.is_empty(),
            "session.accounts must be empty when domain declares no ACCOUNTS"
        );
    }

    /// Debug of a session with accounts shows the count, not the raw G-strkey
    /// list (stable output regardless of list size).
    ///
    /// Uses a distinct account key for `accounts` vs `sub` to verify that the
    /// accounts key does NOT appear in the debug output.
    #[test]
    fn debug_shows_accounts_count_not_raw_list() {
        // A distinct G-strkey for the accounts entry, different from sub so the
        // assertion below can reliably verify accounts are NOT printed verbatim.
        let accounts_key = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        let session = VerifiedCounterpartySession {
            jwt: "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJHQSJ9.signaturex".to_owned(),
            sub: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            home_domain: "example.com".to_owned(),
            accounts: vec![accounts_key.to_owned()],
        };
        let debug = format!("{session:?}");
        assert!(
            debug.contains("accounts_count: 1"),
            "Debug must show accounts_count, not raw list; got: {debug}"
        );
        // The accounts G-key must NOT appear verbatim (we show count only).
        // `sub` uses a different G-key so this assertion targets the accounts entry.
        assert!(
            !debug.contains(accounts_key),
            "Debug must NOT expose raw G-strkeys in accounts; got: {debug}"
        );
    }

    // ── validate_web_auth_endpoint_host (SSRF same-domain bind) ───────────────

    /// SSRF bind (exact match): endpoint host == home_domain → accepted.
    #[test]
    fn ssrf_bind_exact_match_accepted() {
        let result = validate_web_auth_endpoint_host("https://example.com/auth", "example.com");
        assert!(
            result.is_ok(),
            "exact host match must be accepted; got: {result:?}"
        );
    }

    /// SSRF bind (subdomain match): `auth.example.com` vs `example.com` → accepted.
    #[test]
    fn ssrf_bind_subdomain_accepted() {
        let result =
            validate_web_auth_endpoint_host("https://auth.example.com/auth", "example.com");
        assert!(
            result.is_ok(),
            "auth.example.com must be accepted as a subdomain of example.com; got: {result:?}"
        );
    }

    /// SSRF bind (multi-level subdomain): `sep10.auth.example.com` vs `example.com` → accepted.
    #[test]
    fn ssrf_bind_multi_level_subdomain_accepted() {
        let result =
            validate_web_auth_endpoint_host("https://sep10.auth.example.com/auth", "example.com");
        assert!(
            result.is_ok(),
            "multi-level subdomain must be accepted; got: {result:?}"
        );
    }

    /// SSRF bind adversarial: `evil-example.com` must NOT match `example.com`.
    ///
    /// The LEADING DOT in `.{home_domain}` prevents this bypass.
    /// `evil-example.com`.ends_with(`.example.com`) == `false` ← correct.
    #[test]
    fn ssrf_bind_evil_prefix_domain_rejected() {
        let result =
            validate_web_auth_endpoint_host("https://evil-example.com/auth", "example.com");
        assert!(
            matches!(
                result,
                Err(IdentityError::WebAuthEndpointHostMismatch { .. })
            ),
            "evil-example.com must NOT match example.com; got: {result:?}"
        );
    }

    /// SSRF bind adversarial: completely different host rejected.
    #[test]
    fn ssrf_bind_different_host_rejected() {
        let result = validate_web_auth_endpoint_host("https://attacker.org/auth", "example.com");
        assert!(
            matches!(
                result,
                Err(IdentityError::WebAuthEndpointHostMismatch { .. })
            ),
            "different host must be rejected; got: {result:?}"
        );
    }

    /// SSRF bind: trailing-dot host is stripped before comparison (RFC 1034 FQDN form).
    #[test]
    fn ssrf_bind_trailing_dot_host_normalized() {
        let result = validate_web_auth_endpoint_host("https://example.com./auth", "example.com");
        assert!(
            result.is_ok(),
            "trailing-dot host must be normalized and accepted; got: {result:?}"
        );
    }

    /// SSRF bind: unparseable URL is rejected (fail-closed).
    #[test]
    fn ssrf_bind_unparseable_url_rejected() {
        let result = validate_web_auth_endpoint_host("not-a-url", "example.com");
        assert!(
            matches!(
                result,
                Err(IdentityError::WebAuthEndpointHostMismatch { .. })
            ),
            "unparseable URL must be rejected; got: {result:?}"
        );
    }

    /// SSRF bind FQDN guard: empty home_domain degenerates suffix to ".", so it
    /// must reject any endpoint host that doesn't directly match.
    #[test]
    fn ssrf_bind_empty_home_domain_direct_match_only() {
        // An empty home_domain fails is_public_fqdn; falls back to
        // direct string match. "anything.com" != "" so must reject.
        let result = validate_web_auth_endpoint_host("https://anything.com/auth", "");
        assert!(
            matches!(
                result,
                Err(IdentityError::WebAuthEndpointHostMismatch { .. })
            ),
            "empty home_domain must reject non-matching endpoint; got: {result:?}"
        );
    }

    // ── SSRF FQDN guard: single-label home_domain falls back to exact match ──
    //
    // A single-label home_domain (e.g. "com") fails is_public_fqdn (< 2 labels)
    // and therefore falls back to exact-match-only.  Without this guard, the
    // suffix ".com" would match ANY *.com host.  The tests below verify:
    //
    // 1. A single-label home_domain with a different endpoint host is REJECTED.
    // 2. A genuine 2-label subdomain (auth.example.com / example.com) is still
    //    ACCEPTED via the suffix bind.

    /// SSRF guard: single-label home_domain "com" with endpoint "attacker.com"
    /// must be REJECTED (exact-match fallback; "attacker.com" != "com").
    ///
    /// Without the `is_public_fqdn` guard, the suffix `".com"` would match
    /// `"attacker.com".ends_with(".com")`, accepting any *.com host.
    #[test]
    fn ssrf_bind_single_label_home_domain_falls_back_to_exact_match() {
        let result = validate_web_auth_endpoint_host("https://attacker.com/auth", "com");
        assert!(
            matches!(
                result,
                Err(IdentityError::WebAuthEndpointHostMismatch { .. })
            ),
            "single-label home_domain 'com' must reject 'attacker.com' via exact-match fallback; got: {result:?}"
        );
    }

    /// SSRF guard: genuine 2-label subdomain auth.example.com / example.com
    /// is still accepted after the `is_public_fqdn` guard passes.
    #[test]
    fn ssrf_bind_two_label_subdomain_still_accepted_after_fqdn_guard() {
        let result =
            validate_web_auth_endpoint_host("https://auth.example.com/auth", "example.com");
        assert!(
            result.is_ok(),
            "auth.example.com must be accepted as a subdomain of example.com after FQDN guard; got: {result:?}"
        );
    }

    /// The two mainnet SEP-10 errors keep their meaning, and every other
    /// SEP-10 error is a failed exchange.
    #[test]
    fn sep10_errors_map_to_the_identity_errors() {
        let endpoint = "https://auth.example.com/auth";
        let forbidden = sep10_identity_error(
            &Sep10Error::MainnetSigningForbidden {
                detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
            },
            endpoint,
            "example.com",
        );
        assert!(
            matches!(
                &forbidden,
                IdentityError::MainnetSigningForbidden { detail }
                    if detail == MAINNET_SIGNING_REFUSAL_DETAIL
            ),
            "{forbidden:?}"
        );
        let refused = sep10_identity_error(
            &Sep10Error::ProtectedAuthorizationRefused,
            endpoint,
            "example.com",
        );
        assert!(
            matches!(refused, IdentityError::ProtectedAuthorizationRefused),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "the authorization for this SEP-10 authentication was refused; no signed challenge was submitted"
        );
        let failed =
            sep10_identity_error(&Sep10Error::MissingServerSignature, endpoint, "example.com");
        assert!(
            matches!(
                &failed,
                IdentityError::Sep10AuthFailed { reason, .. }
                    if reason.ends_with("(authority: auth.example.com)")
            ),
            "{failed:?}"
        );
    }

    /// `FeatureDisabled` maps to the signing refusal; a refused precondition
    /// and a policy denial are the generic refusal, which names no
    /// precondition.
    #[test]
    fn authorization_errors_map_to_the_identity_errors() {
        use stellar_agent_network::checked::CheckedPrecondition;
        let forbidden = authorization_identity_error(&CheckedAuthorizationError::FeatureDisabled);
        assert!(
            matches!(
                &forbidden,
                IdentityError::MainnetSigningForbidden { detail }
                    if detail == MAINNET_SIGNING_REFUSAL_DETAIL
            ),
            "{forbidden:?}"
        );
        for (error, label) in [
            (
                CheckedAuthorizationError::Refused(CheckedPrecondition::MessageClientAccount),
                "message_client_account",
            ),
            (
                CheckedAuthorizationError::Refused(CheckedPrecondition::ApprovalNonceReused),
                "approval_nonce_reused",
            ),
            (
                CheckedAuthorizationError::PolicyDenied(Box::new(
                    stellar_agent_core::policy::DenyReason::AssetNotAllowlisted,
                )),
                "asset_not_allowlisted",
            ),
        ] {
            let mapped = authorization_identity_error(&error);
            assert!(
                matches!(mapped, IdentityError::ProtectedAuthorizationRefused),
                "{mapped:?}"
            );
            let text = mapped.to_string();
            assert!(!text.contains(label), "{text}");
            assert_eq!(
                text,
                "the authorization for this SEP-10 authentication was refused; no signed challenge was submitted"
            );
        }
    }
}
