//! Friendbot account funding via HTTP GET, and URL allow-list validation.
//!
//! `fund_with_friendbot` makes a single async HTTP GET to an allow-listed
//! Stellar Friendbot endpoint via `reqwest`. Mainnet is rejected structurally:
//! every funding entry returns `NetworkError::FriendbotMainnetForbidden` before
//! any URL check or network call when the passphrase matches Stellar mainnet.
//! Every failure is a [`FriendbotError`], which says whether the request can
//! have reached the Friendbot.
//!
//! # URL allow-listing
//!
//! `validate_friendbot_url` enforces a compile-time constant allow-list of
//! permitted Friendbot hosts. Non-HTTPS URLs, URLs carrying userinfo, and
//! hosts outside the list return [`FriendbotUrlError`].
//! `fund_with_friendbot` applies this rule on every route before any request
//! leaves the host. The CLI `friendbot --friendbot-url-unchecked` escape uses
//! `fund_with_friendbot_unchecked_development` instead.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use stellar_agent_core::error::{NetworkError, ValidationError, WalletError};
use stellar_agent_core::http_body::CappedBodyError;

use crate::account::fetch_account;
use crate::client::StellarRpcClient;
use crate::http_body::read_capped_response;
use crate::redact::{redact_rpc_error, redact_url_authority};
// Structurally rejected for Friendbot calls; shared with the submit-layer
// guards so every refusal compares against the same canonical constant.
use crate::submit::MAINNET_PASSPHRASE;

// ─────────────────────────────────────────────────────────────────────────────
// Friendbot URL allow-list
// ─────────────────────────────────────────────────────────────────────────────

/// Production Friendbot host names used by [`validate_friendbot_url`].
const ALLOWED_FRIENDBOT_HOSTS: &[&str] =
    &["friendbot.stellar.org", "friendbot-futurenet.stellar.org"];

/// Errors returned by [`validate_friendbot_url`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FriendbotUrlError {
    /// The URL could not be parsed.
    #[error("the friendbot URL must be an absolute URL with a host")]
    InvalidUrl,

    /// The URL scheme is not HTTPS.
    #[error("the friendbot URL must use HTTPS")]
    NonHttps,

    /// The URL's host is not in the allow-list.
    #[error("the friendbot host is not in the allow-list (allowed: {allowed})")]
    HostNotAllowed {
        /// Human-readable list of allowed hosts.
        allowed: String,
    },

    /// The URL contains embedded credentials (userinfo).
    ///
    /// Friendbot URLs must not contain a `user:password@host` component.
    /// Embedded credentials can leak into logs and error envelopes.
    #[error("friendbot URL must not contain userinfo (user:pass@host)")]
    CredentialsInUrl,
}

/// Validates a Friendbot endpoint URL against the production allow-list.
///
/// Requires HTTPS, no embedded credentials (userinfo), and a host matching
/// `friendbot.stellar.org` or `friendbot-futurenet.stellar.org`, ignoring ASCII case.
/// [`fund_with_friendbot`] enforces this policy in every build configuration;
/// the MCP `stellar_friendbot` tool also validates its resolved URL.
///
/// [`fund_with_friendbot_unchecked_development`] skips this validation.
/// The hidden `friendbot::fund_with_friendbot_allowing_loopback` entry is available
/// in this crate's unit tests or with `test-loopback` enabled.
/// Integration tests and downstream crates require that feature.
/// It also accepts `localhost` and `127.0.0.1` over HTTP or HTTPS,
/// while still rejecting userinfo.
///
/// # Errors
///
/// - [`FriendbotUrlError::InvalidUrl`] when the URL cannot be parsed or has no host.
/// - [`FriendbotUrlError::CredentialsInUrl`] when the URL contains userinfo.
/// - [`FriendbotUrlError::NonHttps`] when the scheme is not `https`.
/// - [`FriendbotUrlError::HostNotAllowed`] when the host is not in
///   the Friendbot host allow-list.
///
/// # Examples
///
/// ```
/// use stellar_agent_network::friendbot::validate_friendbot_url;
///
/// assert!(validate_friendbot_url("https://friendbot.stellar.org").is_ok());
/// assert!(validate_friendbot_url("http://friendbot.stellar.org").is_err());
/// assert!(validate_friendbot_url("https://evil.example.com").is_err());
/// ```
pub fn validate_friendbot_url(url: &str) -> Result<(), FriendbotUrlError> {
    validate_friendbot_url_inner(url, false)
}

/// Re-export of the core URL userinfo helper.
/// Keeps the `friendbot::redact_url_userinfo` path stable.
pub use crate::redact::redact_url_userinfo;

/// Returns `https://friendbot.stellar.org` for testnet and `None` for all
/// other CAIP-2 variants, including mainnet.
///
/// The default URL passes [`validate_friendbot_url`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::caip2::Caip2;
/// use stellar_agent_network::friendbot::default_friendbot_url;
///
/// assert_eq!(
///     default_friendbot_url(Caip2::Testnet),
///     Some("https://friendbot.stellar.org"),
/// );
/// assert_eq!(default_friendbot_url(Caip2::Mainnet), None);
/// ```
#[must_use]
pub fn default_friendbot_url(
    chain: stellar_agent_core::profile::caip2::Caip2,
) -> Option<&'static str> {
    use stellar_agent_core::profile::caip2::Caip2;
    match chain {
        Caip2::Testnet => Some("https://friendbot.stellar.org"),
        Caip2::Mainnet => None,
        // Forward-compat: any future chain variant has no default Friendbot.
        _ => None,
    }
}

/// Internal implementation shared by [`validate_friendbot_url`] and the
/// funding entries.
///
/// When `allow_loopback` is `true`, `127.0.0.1` and `localhost` are accepted
/// regardless of scheme (wiremock in tests uses plain HTTP on loopback).
fn validate_friendbot_url_inner(url: &str, allow_loopback: bool) -> Result<(), FriendbotUrlError> {
    let parsed = url::Url::parse(url).map_err(|_| FriendbotUrlError::InvalidUrl)?;

    // Reject URLs with embedded credentials before evaluating anything else.
    // Userinfo in a URL can leak into logs and error envelopes.  The check
    // fires for both username-only and username:password forms.  This is
    // defence-in-depth even for the loopback path used in tests; well-formed
    // wiremock URLs never carry credentials.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FriendbotUrlError::CredentialsInUrl);
    }

    let host = parsed.host_str().ok_or(FriendbotUrlError::InvalidUrl)?;

    // Allow loopback for test environments (wiremock binds to 127.0.0.1).
    if allow_loopback && (host == "127.0.0.1" || host == "localhost") {
        return Ok(());
    }

    // Reject non-HTTPS for non-loopback hosts.
    if parsed.scheme() != "https" {
        return Err(FriendbotUrlError::NonHttps);
    }

    let allowed = ALLOWED_FRIENDBOT_HOSTS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host));
    if !allowed {
        let allowed_list = ALLOWED_FRIENDBOT_HOSTS.join(", ");
        return Err(FriendbotUrlError::HostNotAllowed {
            allowed: allowed_list,
        });
    }

    Ok(())
}

/// The result of a successful Friendbot funding request.
///
/// Contains the transaction hash, the funded account ID, and the Friendbot
/// endpoint URL that was used for confirmation and table rendering.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriendbotResult {
    /// The transaction hash of the Friendbot funding transaction.
    pub tx_hash: String,

    /// The account ID that was funded.
    pub account_id: String,

    /// The Friendbot endpoint URL that was called, without its userinfo.
    ///
    /// Only the unchecked entry accepts a URL with a username or password.
    /// Such a URL is printed as [`redact_url_userinfo`] renders it; any other
    /// URL stays as given.
    ///
    /// Included in the result so that table renderers and log consumers can
    /// report which endpoint was used without requiring the caller to
    /// separately track the URL.
    pub friendbot_url_used: String,

    /// Elapsed verification milliseconds for results returned by funding calls,
    /// including poll waits and account reads until a read succeeds.
    ///
    /// Timing starts after RPC client construction and excludes the Friendbot
    /// request, response parsing, and hash validation.
    /// The value saturates at `u64::MAX`; it measures neither a balance change
    /// nor transaction finality.
    funding_confirmed_after_ms: u64,
}

/// A failed funding call.
///
/// `Display` prints the text of [`FriendbotError::error`].
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct FriendbotError {
    /// Why the call failed.
    #[source]
    pub error: WalletError,

    /// Whether the funding request can have reached the Friendbot.
    ///
    /// When `true`, the account can exist or still be created, whatever
    /// `error` says. When `false`, the call sent no request.
    pub request_sent: bool,
}

impl FriendbotError {
    /// A failure before the funding request left the wallet.
    fn before_request(error: WalletError) -> Self {
        Self {
            error,
            request_sent: false,
        }
    }

    /// A failure after the funding request can have left the wallet.
    fn after_request(error: WalletError) -> Self {
        Self {
            error,
            request_sent: true,
        }
    }
}

impl From<FriendbotError> for WalletError {
    fn from(failure: FriendbotError) -> Self {
        failure.error
    }
}

/// Deadline for the funding request, including connection, headers, and body.
const FRIENDBOT_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Issues the funding request under `timeout`, which bounds connection,
/// response headers, and response body consumption alike.
///
/// No redirect is followed: the URL rule holds for the given host only, and a
/// redirect target would get the request unchecked. The 3xx answer comes back
/// as it is.
///
/// The deadline is a parameter so the bound can be exercised without waiting
/// out the production one; [`fund_with_friendbot`] supplies
/// [`FRIENDBOT_REQUEST_TIMEOUT`].
///
/// # Errors
///
/// The transport failure, and whether the request can have reached the
/// Friendbot. A client that was not built, a URL the client refuses and a
/// connection that was not made sent nothing. A timeout counts as arrived,
/// because it can pass at any step.
async fn friendbot_request(
    url: &str,
    timeout: Duration,
) -> Result<reqwest::Response, (reqwest::Error, bool)> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| (error, false))?;
    client.get(url).send().await.map_err(|error| {
        let arrived = !(error.is_connect() || error.is_builder());
        (error, arrived)
    })
}

/// Upper bound, in bytes, on a Friendbot response body.
///
/// Friendbot answers with short JSON documents: the funding transaction on
/// success, a problem document with the "already funded" detail on failure.
/// 64 KiB holds either with room to spare while bounding what a misbehaving
/// endpoint can make the wallet buffer. A longer success body is refused; a
/// longer error body is read up to the limit to classify the failure.
const FRIENDBOT_BODY_LIMIT: usize = 64 * 1024;

/// Reads at most [`FRIENDBOT_BODY_LIMIT`] bytes of an error response's
/// body as lossy UTF-8.
///
/// A body that misses the request deadline, or breaks off, yields what was
/// read before the failure. The caller only classifies the failure it already
/// has, and an unread body classifies as no detail.
async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < FRIENDBOT_BODY_LIMIT {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = FRIENDBOT_BODY_LIMIT - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(
                    error = %redact_rpc_error(&e.to_string()),
                    "fund_with_friendbot: error body read stopped"
                );
                break;
            }
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Whether the body contains `already funded` or `createAccountAlreadyExist`,
/// compared without regard to ASCII case.
///
/// Its twin is `reports_already_funded` in the test-support testnet helpers,
/// which test funding uses; both keep one rule.
fn reports_already_funded(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    body.contains("already funded") || body.contains("createaccountalreadyexist")
}

/// Maximum number of account reads during funding verification.
const FUNDING_VERIFICATION_MAX_POLLS: u32 = 10;

/// Delays before verification polls two through ten; the first has no delay.
/// The nine waits total 29.5 seconds, excluding account read durations.
const FUNDING_VERIFICATION_BACKOFF: [Duration; 9] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(4),
    Duration::from_secs(4),
    Duration::from_secs(5),
    Duration::from_secs(5),
    Duration::from_secs(5),
];

/// Length in hexadecimal characters of a 32-byte Stellar transaction hash.
const TX_HASH_HEX_LEN: usize = 64;

/// Reads `account_id` from `rpc_url` using [`fetch_account`], bounded by
/// `FUNDING_VERIFICATION_MAX_POLLS` and `FUNDING_VERIFICATION_BACKOFF`.
/// Returns the verification duration described by `funding_confirmed_after_ms`
/// in [`FriendbotResult`].
///
/// # Errors
///
/// See the verification errors in [`fund_with_friendbot`].
async fn verify_funding_landed(rpc_url: &str, account_id: &str) -> Result<Duration, WalletError> {
    verify_funding_landed_with(
        rpc_url,
        account_id,
        FUNDING_VERIFICATION_MAX_POLLS,
        &FUNDING_VERIFICATION_BACKOFF,
    )
    .await
}

/// `verify_funding_landed` with caller-supplied poll count and backoff
/// schedule. Production goes through the wrapper above with the module
/// constants; tests inject millisecond-scale schedules so the exhausted-window
/// paths run without real multi-second sleeps. `backoff` must hold at least
/// `max_polls - 1` entries.
async fn verify_funding_landed_with(
    rpc_url: &str,
    account_id: &str,
    max_polls: u32,
    backoff: &[Duration],
) -> Result<Duration, WalletError> {
    let client = StellarRpcClient::new(rpc_url)?;
    let start = std::time::Instant::now();
    // Polling continues through transport errors so a transient RPC failure
    // mid-window does not abort verification. If the final poll fails for any
    // reason other than account absence, surface that error instead of
    // `FriendbotFundingNotConfirmed`.
    let mut last_error: Option<WalletError> = None;
    for attempt in 0..max_polls {
        if attempt > 0 {
            tokio::time::sleep(backoff[(attempt - 1) as usize]).await;
        }
        match fetch_account(&client, account_id, &[]).await {
            Ok(_) => return Ok(start.elapsed()),
            Err(e) => last_error = Some(e),
        }
    }
    match last_error {
        Some(WalletError::Network(NetworkError::AccountNotFound { .. })) | None => Err(
            WalletError::Network(NetworkError::FriendbotFundingNotConfirmed {
                account_id: account_id.to_owned(),
                waited_secs: start.elapsed().as_secs(),
            }),
        ),
        Some(other) => Err(other),
    }
}

/// URL rule applied by [`fund_with_friendbot_inner`].
#[derive(Debug, Clone, Copy)]
enum FriendbotUrlPolicy {
    /// Enforce the production allow-list (`validate_friendbot_url_inner(url, false)`).
    AllowList,
    /// Enforce the production allow-list plus loopback (`validate_friendbot_url_inner(url, true)`).
    #[cfg(any(test, feature = "test-loopback"))]
    AllowLoopback,
    /// Skip URL validation for the CLI `friendbot --friendbot-url-unchecked` escape.
    UncheckedDevelopment,
}

/// Maps a refused Friendbot URL to `NetworkError::RpcUnreachable` without
/// repeating any part of the rejected URL.
fn refused_friendbot_url_error(err: &FriendbotUrlError) -> WalletError {
    WalletError::Network(NetworkError::RpcUnreachable {
        url: "the friendbot endpoint".to_owned(),
        reason: err.to_string(),
    })
}

/// Builds the funding request URL from the endpoint URL.
///
/// The request keeps the endpoint's path and its query pairs other than
/// `addr`, drops its fragment, and ends with one `addr` pair holding
/// `account_id`.
fn friendbot_request_url(
    friendbot_url: &str,
    account_id: &str,
) -> Result<url::Url, FriendbotUrlError> {
    let mut url = url::Url::parse(friendbot_url).map_err(|_| FriendbotUrlError::InvalidUrl)?;
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "addr")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_fragment(None);
    url.query_pairs_mut()
        .clear()
        .extend_pairs(&kept)
        .append_pair("addr", account_id);
    Ok(url)
}

/// The error of a request or a response body that failed in transport.
fn friendbot_transport_error(friendbot_url: &str, error: &reqwest::Error) -> WalletError {
    WalletError::Network(NetworkError::RpcUnreachable {
        url: redact_url_authority(friendbot_url),
        // redact_rpc_error strips any URL authority (including userinfo)
        // that reqwest may embed in the transport-error Display.
        reason: redact_rpc_error(&error.to_string()),
    })
}

/// Issues the Friendbot HTTP GET and settles its response through
/// [`confirm_funding`].
///
/// Callers enforce the mainnet passphrase check, the entry's URL rule, and
/// account strkey parsing before calling this function.
async fn send_friendbot_request(
    friendbot_url: &str,
    account_id: &str,
    rpc_url: &str,
) -> Result<FriendbotResult, FriendbotError> {
    let url = friendbot_request_url(friendbot_url, account_id)
        .map_err(|err| FriendbotError::before_request(refused_friendbot_url_error(&err)))?;

    tracing::debug!(
        account_id = %crate::account::redact_account_id(account_id),
        friendbot_url = %redact_url_authority(friendbot_url),
        "fund_with_friendbot: GET",
    );

    let response = friendbot_request(url.as_str(), FRIENDBOT_REQUEST_TIMEOUT)
        .await
        .map_err(|(e, request_sent)| FriendbotError {
            error: friendbot_transport_error(friendbot_url, &e),
            request_sent,
        })?;
    confirm_funding(response, friendbot_url, &url, account_id, rpc_url)
        .await
        .map_err(FriendbotError::after_request)
}

/// Classifies the Friendbot's `response` and waits for the funded account to
/// appear on `rpc_url`.
///
/// `request_url` is the parsed request URL. It tells whether the endpoint
/// holds userinfo, which the result must not report.
async fn confirm_funding(
    response: reqwest::Response,
    friendbot_url: &str,
    request_url: &url::Url,
    account_id: &str,
    rpc_url: &str,
) -> Result<FriendbotResult, WalletError> {
    if !response.status().is_success() {
        let status = response.status();
        let body = read_error_body(response).await;
        if status == reqwest::StatusCode::BAD_REQUEST && reports_already_funded(&body) {
            return Err(WalletError::Network(
                NetworkError::FriendbotAccountAlreadyFunded {
                    account_id: account_id.to_owned(),
                },
            ));
        }
        return Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: redact_url_authority(friendbot_url),
            reason: format!("Friendbot returned HTTP {}", status.as_u16()),
        }));
    }

    let body = read_capped_response(FRIENDBOT_BODY_LIMIT, response)
        .await
        .map_err(|e| match e {
            CappedBodyError::TooLarge { .. } => {
                WalletError::Network(NetworkError::RpcUnreachable {
                    url: redact_url_authority(friendbot_url),
                    reason: format!("Friendbot {e}"),
                })
            }
            CappedBodyError::Read(e) => friendbot_transport_error(friendbot_url, &e),
        })?;

    // Parse the Friendbot JSON response; only the `hash` field is used.
    let body: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        WalletError::Network(NetworkError::RpcUnreachable {
            url: redact_url_authority(friendbot_url),
            // redact_rpc_error applied for defence-in-depth.
            reason: format!(
                "Friendbot response parse error: {}",
                redact_rpc_error(&e.to_string())
            ),
        })
    })?;

    let tx_hash = body
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            // A 200 OK Friendbot response without a `hash` field is
            // structurally unexpected. Report an RPC-layer error rather than
            // fabricating success.
            WalletError::Network(NetworkError::RpcUnreachable {
                url: redact_url_authority(friendbot_url),
                reason: "Friendbot response missing `hash` field".to_owned(),
            })
        })?
        .to_owned();

    // The hash is the Friendbot's text and is printed as received, so only
    // the transaction-hash shape is accepted.
    if tx_hash.len() != TX_HASH_HEX_LEN || !tx_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: redact_url_authority(friendbot_url),
            reason: "Friendbot response hash is not 64 hex characters".to_owned(),
        }));
    }

    let confirmed_after = verify_funding_landed(rpc_url, account_id).await?;

    Ok(FriendbotResult {
        tx_hash,
        account_id: account_id.to_owned(),
        friendbot_url_used: if request_url.username().is_empty() && request_url.password().is_none()
        {
            friendbot_url.to_owned()
        } else {
            redact_url_userinfo(friendbot_url)
        },
        funding_confirmed_after_ms: u64::try_from(confirmed_after.as_millis()).unwrap_or(u64::MAX),
    })
}

/// Shared body for all Friendbot funding entries.
///
/// Check order: mainnet passphrase refusal, entry URL rule, account strkey
/// parse, then the HTTP request and confirmation poll.
async fn fund_with_friendbot_inner(
    friendbot_url: &str,
    account_id: &str,
    network_passphrase: &str,
    rpc_url: &str,
    url_policy: FriendbotUrlPolicy,
) -> Result<FriendbotResult, FriendbotError> {
    // Structural mainnet rejection: no URL check or network call on mainnet.
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(FriendbotError::before_request(WalletError::Network(
            NetworkError::FriendbotMainnetForbidden,
        )));
    }

    let url_check = match url_policy {
        FriendbotUrlPolicy::AllowList => validate_friendbot_url_inner(friendbot_url, false),
        #[cfg(any(test, feature = "test-loopback"))]
        FriendbotUrlPolicy::AllowLoopback => validate_friendbot_url_inner(friendbot_url, true),
        FriendbotUrlPolicy::UncheckedDevelopment => Ok(()),
    };
    if let Err(err) = url_check {
        return Err(FriendbotError::before_request(refused_friendbot_url_error(
            &err,
        )));
    }

    // The request and its event carry only an account that passed this parse.
    stellar_strkey::ed25519::PublicKey::from_string(account_id).map_err(|_| {
        FriendbotError::before_request(WalletError::Validation(ValidationError::address_argument(
            "account_id",
        )))
    })?;

    send_friendbot_request(friendbot_url, account_id, rpc_url).await
}

/// Requests Friendbot funding and waits until the account is readable on `rpc_url`.
///
/// The checks run in order: mainnet passphrase refusal, [`validate_friendbot_url`],
/// then G-strkey validation of `account_id`, all before network requests.
///
/// Makes a single async HTTP GET to `friendbot_url` via `reqwest`. The request
/// keeps the URL's path and its query pairs other than `addr`, drops its
/// fragment, and ends with one `addr={account_id}` pair.
/// A successful response must be at most 64 KiB and contain a string `hash`
/// of exactly 64 ASCII hexadecimal characters before account verification
/// begins.
/// A successful account read confirms existence on the queried RPC;
/// it does not establish a balance increase or the funding transaction's finality.
/// Serialized [`FriendbotResult`] includes `funding_confirmed_after_ms`: elapsed
/// milliseconds from after RPC client construction through the successful account
/// read, including poll waits, saturated at `u64::MAX`.
/// This field is private in Rust.
///
/// # Errors
///
/// [`FriendbotError`] carries one of the errors below. Its `request_sent` is
/// `false` for a check before the request, a client that cannot be built, and
/// a Friendbot that does not accept the connection. It is `true` for every
/// later failure.
///
/// - [`WalletError::Network`] wrapping [`NetworkError::FriendbotMainnetForbidden`]
///   if `network_passphrase` matches the Stellar mainnet passphrase.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] with
///   `url: "the friendbot endpoint"` if `friendbot_url` fails
///   [`validate_friendbot_url`] or, for the unchecked entry, does not parse as
///   a URL.
/// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
///   if `account_id` is not a valid G-strkey.
/// - [`WalletError::Network`] wrapping
///   [`NetworkError::FriendbotAccountAlreadyFunded`] if Friendbot answers
///   HTTP 400 with `already funded` or `createAccountAlreadyExist` in the
///   first 64 KiB of the body, compared without regard to ASCII case.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] if
///   the Friendbot HTTP endpoint is unreachable or answers without a success
///   status. No redirect is followed, so a 3xx answer refuses.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] if
///   the Friendbot response is longer than 64 KiB, cannot be parsed, lacks a
///   string `hash` field, or has an invalid hash shape as described above.
/// - RPC client-construction errors return before verification polling.
///   Verification retries every failed account read, up to ten polls.
///   If the final read returns [`NetworkError::AccountNotFound`], the call returns
///   [`WalletError::Network`] wrapping [`NetworkError::FriendbotFundingNotConfirmed`].
///   Any other final read error returns unchanged, including RPC and decoding errors.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::fund_with_friendbot;
///
/// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
/// let result = fund_with_friendbot(
///     "https://friendbot.stellar.org",
///     "GABC...XYZ",
///     "Test SDF Network ; September 2015",
///     "https://soroban-testnet.stellar.org",
/// ).await?;
/// println!("funded with tx: {}", result.tx_hash);
/// # Ok(()) }
/// ```
pub async fn fund_with_friendbot(
    friendbot_url: &str,
    account_id: &str,
    network_passphrase: &str,
    rpc_url: &str,
) -> Result<FriendbotResult, FriendbotError> {
    fund_with_friendbot_inner(
        friendbot_url,
        account_id,
        network_passphrase,
        rpc_url,
        FriendbotUrlPolicy::AllowList,
    )
    .await
}

/// Requests funding with the shared [`fund_with_friendbot`] contract while
/// skipping [`validate_friendbot_url`].
///
/// The CLI selects this entry for `friendbot --friendbot-url-unchecked`.
///
/// # Errors
///
/// See [`fund_with_friendbot`] for shared failures.
/// URL policy validation is skipped; URL parsing still follows mainnet
/// refusal and account validation, before any request.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::fund_with_friendbot_unchecked_development;
///
/// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
/// let result = fund_with_friendbot_unchecked_development(
///     "http://127.0.0.1:8000/friendbot",
///     "GABC...XYZ",
///     "Test SDF Network ; September 2015",
///     "http://127.0.0.1:8000/rpc",
/// ).await?;
/// println!("funded with tx: {}", result.tx_hash);
/// # Ok(()) }
/// ```
pub async fn fund_with_friendbot_unchecked_development(
    friendbot_url: &str,
    account_id: &str,
    network_passphrase: &str,
    rpc_url: &str,
) -> Result<FriendbotResult, FriendbotError> {
    fund_with_friendbot_inner(
        friendbot_url,
        account_id,
        network_passphrase,
        rpc_url,
        FriendbotUrlPolicy::UncheckedDevelopment,
    )
    .await
}

/// Funds a non-mainnet account via an allow-listed or loopback Friendbot URL.
///
/// Available only in tests or when the `test-loopback` feature is enabled.
/// Accepts `127.0.0.1` and `localhost` over HTTP or HTTPS in addition to
/// the Friendbot host allow-list, and still refuses the mainnet passphrase,
/// embedded URL credentials, non-loopback non-allow-listed hosts, and an
/// invalid account.
///
/// # Errors
///
/// Same as [`fund_with_friendbot`], except loopback hosts are accepted.
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-loopback"))]
#[doc(hidden)]
pub async fn fund_with_friendbot_allowing_loopback(
    friendbot_url: &str,
    account_id: &str,
    network_passphrase: &str,
    rpc_url: &str,
) -> Result<FriendbotResult, FriendbotError> {
    fund_with_friendbot_inner(
        friendbot_url,
        account_id,
        network_passphrase,
        rpc_url,
        FriendbotUrlPolicy::AllowLoopback,
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; assertions via unwrap/expect are idiomatic in unit tests"
    )]

    use super::*;

    /// A refused account reaches neither the GET event nor a request.
    #[test]
    fn refused_friendbot_account_stays_out_of_the_event() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            let FriendbotError { error, .. } = runtime
                .block_on(fund_with_friendbot_allowing_loopback(
                    "http://127.0.0.1:9/friendbot",
                    "credmarker7",
                    "Test SDF Network ; September 2015",
                    "http://127.0.0.1:9",
                ))
                .unwrap_err();
            assert_eq!(error.code(), "validation.address_invalid");
            assert!(!error.to_string().contains("credmarker7"), "{error}");
        });
        assert!(!logs.contains("credmarker7"), "{logs}");
        assert!(!logs.contains("fund_with_friendbot: GET"), "{logs}");
    }

    #[tokio::test]
    async fn the_normal_entry_refuses_loopback() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        let mock = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let FriendbotError {
            error,
            request_sent,
        } = fund_with_friendbot(
            &mock.uri(),
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &mock.uri(),
        )
        .await
        .expect_err("the normal entry must refuse loopback URLs");
        assert!(!request_sent);

        assert_eq!(error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = error else {
            unreachable!("expected RpcUnreachable: {error:?}");
        };
        assert_eq!(url, "the friendbot endpoint");
        assert_eq!(reason, "the friendbot URL must use HTTPS");
        mock.verify().await;
        assert!(mock.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn friendbot_url_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        for url in [
            CREDENTIAL_MARKER.to_owned(),
            format!("http://friendbot.stellar.org/{CREDENTIAL_MARKER}"),
            format!("https://{CREDENTIAL_MARKER}.example"),
            format!("https://{CREDENTIAL_MARKER}@friendbot.stellar.org"),
            format!("data:{CREDENTIAL_MARKER}"),
        ] {
            let error = validate_friendbot_url(&url).unwrap_err();
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, &CREDENTIAL_MARKER.to_ascii_lowercase());
        }

        let mock = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let cases = [
            (
                format!("http://{CREDENTIAL_MARKER}:pass@{}", mock.address()),
                "friendbot URL must not contain userinfo (user:pass@host)",
            ),
            (
                format!("https://{}/{CREDENTIAL_MARKER}", mock.address()),
                "the friendbot host is not in the allow-list (allowed: friendbot.stellar.org, friendbot-futurenet.stellar.org)",
            ),
            (
                format!("not a url {CREDENTIAL_MARKER}"),
                "the friendbot URL must be an absolute URL with a host",
            ),
        ];

        for (refused_url, expected_reason) in cases {
            let FriendbotError {
                error,
                request_sent,
            } = fund_with_friendbot(
                &refused_url,
                FUNDED_ACCOUNT,
                TESTNET_PASSPHRASE_FOR_TESTS,
                &mock.uri(),
            )
            .await
            .expect_err("the normal entry must refuse the URL");
            assert!(!request_sent);
            assert_eq!(error.code(), "network.rpc_unreachable");
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, &CREDENTIAL_MARKER.to_ascii_lowercase());
            let json =
                serde_json::to_string(&stellar_agent_core::envelope::Envelope::<()>::err(&error))
                    .unwrap();
            assert!(!json.to_ascii_uppercase().contains(CREDENTIAL_MARKER));
            let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = error else {
                unreachable!("expected RpcUnreachable: {error:?}");
            };
            assert_eq!(url, "the friendbot endpoint");
            assert_eq!(reason, expected_reason);
        }

        mock.verify().await;
        assert!(mock.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_normal_entry_orders_mainnet_before_url_before_account() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        let mock = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let FriendbotError {
            error: url_error,
            request_sent,
        } = fund_with_friendbot(
            &mock.uri(),
            "not-a-strkey",
            TESTNET_PASSPHRASE_FOR_TESTS,
            &mock.uri(),
        )
        .await
        .expect_err("refused URL must fire before account parse");
        assert!(!request_sent);
        assert_eq!(url_error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = url_error else {
            unreachable!("expected RpcUnreachable: {url_error:?}");
        };
        assert_eq!(url, "the friendbot endpoint");
        assert_eq!(reason, "the friendbot URL must use HTTPS");

        let FriendbotError {
            error: mainnet_error,
            request_sent,
        } = fund_with_friendbot(&mock.uri(), "not-a-strkey", MAINNET_PASSPHRASE, &mock.uri())
            .await
            .expect_err("mainnet refusal must fire before URL validation");
        assert!(!request_sent);
        assert!(
            matches!(
                mainnet_error,
                WalletError::Network(NetworkError::FriendbotMainnetForbidden)
            ),
            "expected FriendbotMainnetForbidden, got: {mainnet_error:?}"
        );

        mock.verify().await;
        assert!(mock.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_loopback_entry_allows_loopback_and_enforces_other_rules() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::matchers::{any, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let ok_mock = MockServer::start().await;
        let expected_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hash": expected_hash,
                "_links": {}
            })))
            .expect(1)
            .mount(&ok_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [{
                    "key": account_ledger_key_xdr(FUNDED_ACCOUNT),
                    "xdr": account_entry_xdr(FUNDED_ACCOUNT, 100_000_000_000, 0),
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 100
            })))
            .mount(&ok_mock)
            .await;

        let funded = fund_with_friendbot_allowing_loopback(
            &ok_mock.uri(),
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &ok_mock.uri(),
        )
        .await
        .expect("loopback entry must succeed against mocked 200");
        assert_eq!(funded.tx_hash, expected_hash);
        assert_eq!(funded.account_id, FUNDED_ACCOUNT);
        assert_eq!(funded.friendbot_url_used, ok_mock.uri());
        ok_mock.verify().await;

        let zero_mock = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&zero_mock)
            .await;

        let cred_url = format!("http://user:pass@{}", zero_mock.address());
        let FriendbotError {
            error: cred_error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            &cred_url,
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &zero_mock.uri(),
        )
        .await
        .expect_err("loopback entry must still refuse userinfo");
        assert!(!request_sent);
        assert_eq!(cred_error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = cred_error else {
            unreachable!("expected RpcUnreachable: {cred_error:?}");
        };
        assert_eq!(url, "the friendbot endpoint");
        assert_eq!(
            reason,
            "friendbot URL must not contain userinfo (user:pass@host)"
        );

        let FriendbotError {
            error: remote_error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            "http://192.0.2.1/",
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &zero_mock.uri(),
        )
        .await
        .expect_err("loopback entry must refuse non-loopback HTTP hosts");
        assert!(!request_sent);
        assert_eq!(remote_error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = remote_error
        else {
            unreachable!("expected RpcUnreachable: {remote_error:?}");
        };
        assert_eq!(url, "the friendbot endpoint");
        assert_eq!(reason, "the friendbot URL must use HTTPS");

        let FriendbotError {
            error: mainnet_error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            &zero_mock.uri(),
            FUNDED_ACCOUNT,
            MAINNET_PASSPHRASE,
            &zero_mock.uri(),
        )
        .await
        .expect_err("loopback entry must refuse mainnet");
        assert!(!request_sent);
        assert!(
            matches!(
                mainnet_error,
                WalletError::Network(NetworkError::FriendbotMainnetForbidden)
            ),
            "expected FriendbotMainnetForbidden, got: {mainnet_error:?}"
        );

        zero_mock.verify().await;
        assert!(zero_mock.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_development_entry_bypasses_url_check_and_keeps_mainnet_and_account_checks() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::matchers::{any, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let ok_mock = MockServer::start().await;
        let expected_hash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hash": expected_hash,
                "_links": {}
            })))
            .expect(1)
            .mount(&ok_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [{
                    "key": account_ledger_key_xdr(FUNDED_ACCOUNT),
                    "xdr": account_entry_xdr(FUNDED_ACCOUNT, 100_000_000_000, 0),
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 100
            })))
            .mount(&ok_mock)
            .await;

        let funded = fund_with_friendbot_unchecked_development(
            &ok_mock.uri(),
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &ok_mock.uri(),
        )
        .await
        .expect("development entry must reach the mock and return its outcome");
        assert_eq!(funded.tx_hash, expected_hash);
        assert_eq!(funded.account_id, FUNDED_ACCOUNT);
        assert_eq!(funded.friendbot_url_used, ok_mock.uri());
        ok_mock.verify().await;

        let zero_mock = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&zero_mock)
            .await;

        let FriendbotError {
            error: mainnet_error,
            request_sent,
        } = fund_with_friendbot_unchecked_development(
            &zero_mock.uri(),
            FUNDED_ACCOUNT,
            MAINNET_PASSPHRASE,
            &zero_mock.uri(),
        )
        .await
        .expect_err("development entry must refuse mainnet");
        assert!(!request_sent);
        assert!(
            matches!(
                mainnet_error,
                WalletError::Network(NetworkError::FriendbotMainnetForbidden)
            ),
            "expected FriendbotMainnetForbidden, got: {mainnet_error:?}"
        );

        let FriendbotError {
            error: account_error,
            request_sent,
        } = fund_with_friendbot_unchecked_development(
            &zero_mock.uri(),
            "not-a-strkey",
            TESTNET_PASSPHRASE_FOR_TESTS,
            &zero_mock.uri(),
        )
        .await
        .expect_err("development entry must refuse invalid accounts");
        assert!(!request_sent);
        assert_eq!(account_error.code(), "validation.address_invalid");

        zero_mock.verify().await;
        assert!(zero_mock.received_requests().await.unwrap().is_empty());
    }

    /// A redirect answer refuses, and its target gets no request.
    #[tokio::test]
    async fn a_redirecting_friendbot_refuses() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/friendbot", target.uri())),
            )
            .expect(2)
            .mount(&server)
            .await;
        for error in [
            fund_with_friendbot_allowing_loopback(
                &server.uri(),
                FUNDED_ACCOUNT,
                TESTNET_PASSPHRASE_FOR_TESTS,
                "http://127.0.0.1:1",
            )
            .await,
            fund_with_friendbot_unchecked_development(
                &server.uri(),
                FUNDED_ACCOUNT,
                TESTNET_PASSPHRASE_FOR_TESTS,
                "http://127.0.0.1:1",
            )
            .await,
        ] {
            let FriendbotError {
                error,
                request_sent,
            } = error.expect_err("a redirect must refuse");
            assert!(request_sent);
            assert_eq!(error.code(), "network.rpc_unreachable");
            assert!(
                error.to_string().contains("Friendbot returned HTTP 302"),
                "{error}"
            );
        }
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    /// The reported endpoint holds no username or password. A URL without
    /// userinfo is reported as given, without a trailing slash.
    #[tokio::test]
    async fn the_reported_friendbot_url_holds_no_userinfo() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"hash": SUCCESS_HASH})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [{
                    "key": account_ledger_key_xdr(FUNDED_ACCOUNT),
                    "xdr": account_entry_xdr(FUNDED_ACCOUNT, 100_000_000_000, 0),
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 100
            })))
            .mount(&server)
            .await;
        let plain = server.uri();
        let with_userinfo = |userinfo: &str| plain.replace("://", &format!("://{userinfo}@"));
        for given in [
            plain.clone(),
            with_userinfo("operator:FRIENDBOTSECRET"),
            with_userinfo(":FRIENDBOTSECRET"),
            with_userinfo("operator"),
        ] {
            let used = fund_with_friendbot_unchecked_development(
                &given,
                FUNDED_ACCOUNT,
                TESTNET_PASSPHRASE_FOR_TESTS,
                &plain,
            )
            .await
            .expect("the endpoint funds the account")
            .friendbot_url_used;
            if given == plain {
                assert_eq!(used, plain);
            } else {
                assert!(used.contains(plain.trim_start_matches("http://")), "{used}");
                assert!(!used.contains("FRIENDBOTSECRET"), "{used}");
                assert!(!used.contains("operator"), "{used}");
            }
        }
    }

    /// Accepts one request, answers with `headers`, then stalls forever.
    async fn stalled_friendbot(headers: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://funding-user:funding-secret@{}/private-funding-path?addr=private-account",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request_head(&mut socket).await;
            socket.write_all(headers).await.unwrap();
            std::future::pending::<()>().await;
        });
        (url, server)
    }

    /// Reads one HTTP request head from `socket`.
    async fn read_request_head(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt as _;
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0 && request.len() + count <= 4096);
            request.extend_from_slice(&chunk[..count]);
        }
    }

    /// Answers one request on loopback with `body` in chunked transfer
    /// encoding, which declares no length, then closes the connection.
    async fn chunked_friendbot(body: &str) -> String {
        use tokio::io::AsyncWriteExt as _;
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.as_bytes().chunks(4096) {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request_head(&mut socket).await;
            // The client hangs up once it refuses the body, which can fail
            // this write; the test asserts on the client's side.
            socket.write_all(&response).await.ok();
        });
        url
    }

    /// The transaction hash in the padded Friendbot answers.
    const SUCCESS_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A successful Friendbot answer carrying [`SUCCESS_HASH`], padded to
    /// exactly `len` bytes of JSON.
    fn padded_success_body(len: usize) -> String {
        let head = format!("{{\"hash\":\"{SUCCESS_HASH}\",\"pad\":\"");
        let tail = "\"}";
        let body = format!("{head}{}{tail}", "a".repeat(len - head.len() - tail.len()));
        assert_eq!(body.len(), len);
        body
    }

    /// A success body one byte over the limit is refused before funding is
    /// verified, whether its length is declared or it arrives chunked.
    #[tokio::test]
    async fn success_body_over_64_kib_returns_rpc_unreachable() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        let body = padded_success_body(FRIENDBOT_BODY_LIMIT + 1);
        let declared = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
            .mount(&declared)
            .await;
        let chunked = chunked_friendbot(&body).await;

        for friendbot_url in [declared.uri(), chunked] {
            let rpc = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200))
                .expect(0)
                .mount(&rpc)
                .await;

            let FriendbotError {
                error,
                request_sent,
            } = fund_with_friendbot_allowing_loopback(
                &friendbot_url,
                FUNDED_ACCOUNT,
                TESTNET_PASSPHRASE_FOR_TESTS,
                &rpc.uri(),
            )
            .await
            .expect_err("a body over the limit must fail");
            assert!(request_sent);

            let WalletError::Network(NetworkError::RpcUnreachable { reason, .. }) = error else {
                unreachable!("expected RpcUnreachable: {error:?}");
            };
            assert_eq!(
                reason,
                "Friendbot response body exceeds the limit of 65536 bytes"
            );
            rpc.verify().await;
        }
    }

    /// A success body of exactly the limit funds the account.
    #[tokio::test]
    async fn success_body_at_64_kib_preserves_funding_result() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(padded_success_body(FRIENDBOT_BODY_LIMIT)),
            )
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [{
                    "key": account_ledger_key_xdr(FUNDED_ACCOUNT),
                    "xdr": account_entry_xdr(FUNDED_ACCOUNT, 100_000_000_000, 0),
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 100
            })))
            .mount(&mock)
            .await;

        let funded = fund_with_friendbot_allowing_loopback(
            &mock.uri(),
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &mock.uri(),
        )
        .await
        .expect("a body at the limit must fund the account");
        assert_eq!(funded.tx_hash, SUCCESS_HASH);
        assert_eq!(funded.account_id, FUNDED_ACCOUNT);
        mock.verify().await;
    }

    /// A success body that breaks off before its declared length is the
    /// transport error, not a parse or size refusal.
    #[tokio::test]
    async fn success_body_broken_mid_stream_returns_the_transport_error() {
        let friendbot_url =
            truncated_friendbot(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n{\"hash\":\"0123")
                .await;
        let FriendbotError {
            error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            &friendbot_url,
            FUNDED_ACCOUNT,
            TESTNET_PASSPHRASE_FOR_TESTS,
            "http://127.0.0.1:1",
        )
        .await
        .expect_err("a success body that breaks off must fail");
        assert!(request_sent);
        assert_eq!(error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = error else {
            unreachable!("expected RpcUnreachable: {error:?}");
        };
        assert_eq!(url, redact_url_authority(&friendbot_url));
        assert_eq!(reason, "error decoding response body");
    }

    /// Bounds each deadline assertion from the outside, so a request that
    /// carries no deadline fails here instead of running until the test
    /// harness is killed.
    const STALL_GUARD: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn the_funding_deadline_bounds_stalled_headers() {
        let (url, server) = stalled_friendbot(b"").await;
        let (error, arrived) = tokio::time::timeout(
            STALL_GUARD,
            friendbot_request(&url, Duration::from_millis(200)),
        )
        .await
        .expect("the request deadline must bound stalled headers")
        .expect_err("stalled headers must reach the deadline");
        assert!(error.is_timeout(), "expected a deadline expiry: {error}");
        assert!(arrived);
        server.abort();
    }

    #[tokio::test]
    async fn the_funding_deadline_bounds_a_stalled_body() {
        let (url, server) =
            stalled_friendbot(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n{\"hash\":").await;
        let error = tokio::time::timeout(STALL_GUARD, async {
            friendbot_request(&url, Duration::from_millis(200))
                .await
                .expect("headers arrive before the deadline")
                .text()
                .await
        })
        .await
        .expect("the request deadline must bound a stalled body")
        .expect_err("a stalled body must reach the deadline");
        assert!(error.is_timeout(), "expected a deadline expiry: {error}");
        server.abort();
    }

    /// The deadline the production path supplies, pinned at its call site so
    /// the bound the tests above exercise is the one funding actually carries.
    #[test]
    fn funding_carries_the_documented_deadline() {
        assert_eq!(FRIENDBOT_REQUEST_TIMEOUT, Duration::from_secs(20));
        // The boundary is the attribute on its own line: the token also
        // appears inside a doc comment above, and `lines` reads alike on
        // either line ending.
        let production: Vec<&str> = include_str!("friendbot.rs")
            .lines()
            .take_while(|line| line.trim() != "#[cfg(test)]")
            .collect();
        assert_eq!(
            production
                .iter()
                .filter(|line| {
                    // Two needles, so an edit that rewrites the call site does
                    // not rewrite what this test looks for.
                    line.contains("friendbot_request(")
                        && line.contains("FRIENDBOT_REQUEST_TIMEOUT")
                })
                .count(),
            1,
            "the funding request must carry the deadline constant"
        );
    }

    #[tokio::test]
    async fn funding_debug_log_redacts_friendbot_url() {
        use stellar_agent_test_support::CaptureWriter;
        use wiremock::{Mock, ResponseTemplate, matchers::any};

        let server = wiremock::MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let authority = server.uri();
        let friendbot_url = format!(
            "http://SENTINEL-USER:SENTINEL-PASS@{}/SENTINEL-PATH?k=SENTINEL-QUERY",
            server.address()
        );
        let writer = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_ansi(false)
            .with_writer(writer.clone())
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let guard = tracing::dispatcher::set_default(&dispatch);
        tracing::callsite::rebuild_interest_cache();

        let FriendbotError {
            error,
            request_sent,
        } = send_friendbot_request(&friendbot_url, FUNDED_ACCOUNT, "http://127.0.0.1:1")
            .await
            .expect_err("the mock returns HTTP 404");
        assert!(request_sent);
        drop(guard);
        assert_eq!(error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = error else {
            unreachable!("expected an HTTP failure");
        };
        assert_eq!(url, authority);
        assert_eq!(reason, "Friendbot returned HTTP 404");

        let logs = writer.captured_str();
        assert!(!logs.contains("SENTINEL-"), "friendbot URL leaked: {logs}");
        assert!(logs.contains(&authority), "missing URL authority: {logs}");
    }

    /// The account Friendbot is asked to fund in the error-status tests.
    const FUNDED_ACCOUNT: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    /// Funds [`FUNDED_ACCOUNT`] against a Friendbot mock that answers
    /// `status` with `body`, and returns the error.
    async fn fund_against(status: u16, body: String) -> WalletError {
        use wiremock::{Mock, ResponseTemplate, matchers::any};

        let server = wiremock::MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        let failure = fund_with_friendbot_allowing_loopback(
            &server.uri(),
            FUNDED_ACCOUNT,
            "Test SDF Network ; September 2015",
            "http://127.0.0.1:1",
        )
        .await
        .expect_err("an error status must fail");
        assert!(failure.request_sent, "{failure:?}");
        failure.error
    }

    /// Friendbot answers HTTP 400 with an "account already funded" detail
    /// for an account at or above the Friendbot starting balance.
    #[tokio::test]
    async fn an_already_funded_account_reports_the_already_funded_code() {
        let error = fund_against(
            400,
            serde_json::json!({
                "type": "https://stellar.org/horizon-errors/bad_request",
                "title": "Bad Request",
                "status": 400,
                "detail": "account already funded to starting balance",
            })
            .to_string(),
        )
        .await;
        assert_eq!(error.code(), "network.friendbot_account_already_funded");
        let WalletError::Network(NetworkError::FriendbotAccountAlreadyFunded { account_id }) =
            &error
        else {
            unreachable!("expected the already-funded refusal: {error:?}");
        };
        assert_eq!(account_id, FUNDED_ACCOUNT);
        assert!(error.message().contains(FUNDED_ACCOUNT), "{error}");
    }

    /// The funding request keeps the endpoint's path and other query pairs,
    /// drops its fragment, and carries exactly one `addr` holding the account.
    #[tokio::test]
    async fn friendbot_preserves_query_and_drops_fragment() {
        use wiremock::{Mock, ResponseTemplate, matchers::any};

        let cases: [(&str, &[(&str, &str)]); 5] = [
            ("/friendbot", &[]),
            ("/friendbot?lang=en", &[("lang", "en")]),
            ("/friendbot#details", &[]),
            ("/friendbot?lang=en#details", &[("lang", "en")]),
            ("/friendbot?addr=GOTHER&lang=en", &[("lang", "en")]),
        ];
        for (suffix, kept) in cases {
            let server = wiremock::MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "type": "https://stellar.org/horizon-errors/bad_request",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)",
                })))
                .mount(&server)
                .await;

            let FriendbotError {
                error,
                request_sent,
            } = fund_with_friendbot_allowing_loopback(
                &format!("{}{suffix}", server.uri()),
                FUNDED_ACCOUNT,
                "Test SDF Network ; September 2015",
                "http://127.0.0.1:1",
            )
            .await
            .expect_err("the existing-account answer must fail");
            assert!(request_sent);
            assert_eq!(
                error.code(),
                "network.friendbot_account_already_funded",
                "{suffix}"
            );

            let requests = server.received_requests().await.expect("recorded requests");
            assert_eq!(requests.len(), 1, "{suffix}");
            let url = &requests[0].url;
            assert_eq!(url.path(), "/friendbot", "{suffix}");
            let (addrs, others): (Vec<_>, Vec<_>) = url
                .query_pairs()
                .into_owned()
                .partition(|(key, _)| key == "addr");
            assert_eq!(
                addrs,
                [("addr".to_owned(), FUNDED_ACCOUNT.to_owned())],
                "{suffix}"
            );
            let expected: Vec<(String, String)> = kept
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
            assert_eq!(others, expected, "{suffix}");
        }
    }

    /// An account created by an earlier attempt carries the same funding code.
    #[tokio::test]
    async fn an_existing_account_reports_the_already_funded_code() {
        for detail in [
            "createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)",
            "CREATEACCOUNTALREADYEXIST",
            "createaccountalreadyexist",
        ] {
            let error = fund_against(
                400,
                serde_json::json!({
                    "type": "https://stellar.org/horizon-errors/bad_request",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": detail,
                })
                .to_string(),
            )
            .await;
            assert_eq!(
                error.code(),
                "network.friendbot_account_already_funded",
                "{detail}"
            );
            let WalletError::Network(NetworkError::FriendbotAccountAlreadyFunded { account_id }) =
                &error
            else {
                unreachable!("expected an existing account: {error:?}");
            };
            assert_eq!(account_id, FUNDED_ACCOUNT);
            assert!(error.message().contains(FUNDED_ACCOUNT), "{error}");
        }
    }

    /// Only a 400 whose body carries the detail is the already-funded
    /// refusal; every other error status keeps the unreachable code.
    #[tokio::test]
    async fn other_error_answers_stay_rpc_unreachable() {
        for (status, body) in [
            (400, r#"{"detail":"invalid address"}"#.to_owned()),
            (500, r#"{"detail":"account already funded"}"#.to_owned()),
            (404, r#"{"detail":"createAccountAlreadyExist"}"#.to_owned()),
            (500, r#"{"detail":"CREATEACCOUNTALREADYEXIST"}"#.to_owned()),
        ] {
            let error = fund_against(status, body).await;
            assert_eq!(error.code(), "network.rpc_unreachable", "HTTP {status}");
            let WalletError::Network(NetworkError::RpcUnreachable { reason, .. }) = error else {
                unreachable!("expected an HTTP failure");
            };
            assert_eq!(reason, format!("Friendbot returned HTTP {status}"));
        }
    }

    /// Accepts one request, answers with `response`, then closes the
    /// connection, so a body shorter than its `Content-Length` breaks off.
    async fn truncated_friendbot(response: &'static [u8]) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0 && request.len() + count <= 4096);
                request.extend_from_slice(&chunk[..count]);
            }
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        url
    }

    /// A body that breaks off is classified by what arrived before the
    /// break: the already-funded detail still yields its code, and a body cut
    /// before the detail stays the unreachable refusal with the status.
    #[tokio::test]
    async fn an_interrupted_error_body_is_classified_by_what_arrived() {
        let funded = truncated_friendbot(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 1024\r\n\r\n\
              {\"detail\":\"account already funded to starting balance\"",
        )
        .await;
        let FriendbotError {
            error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            &funded,
            FUNDED_ACCOUNT,
            "Test SDF Network ; September 2015",
            "http://127.0.0.1:1",
        )
        .await
        .expect_err("an interrupted error answer must fail");
        assert!(request_sent);
        assert_eq!(error.code(), "network.friendbot_account_already_funded");

        let cut = truncated_friendbot(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 1024\r\n\r\n{\"detail\":\"acc",
        )
        .await;
        let FriendbotError {
            error,
            request_sent,
        } = fund_with_friendbot_allowing_loopback(
            &cut,
            FUNDED_ACCOUNT,
            "Test SDF Network ; September 2015",
            "http://127.0.0.1:1",
        )
        .await
        .expect_err("an interrupted error answer must fail");
        assert!(request_sent);
        let WalletError::Network(NetworkError::RpcUnreachable { reason, .. }) = error else {
            unreachable!("expected the unreachable refusal: {error:?}");
        };
        assert_eq!(reason, "Friendbot returned HTTP 400");
    }

    /// The classification reads only the first 64 KiB of the body: a detail
    /// past the bound is not read.
    #[tokio::test]
    async fn a_detail_past_the_body_bound_is_not_read() {
        let body = format!("{}account already funded", " ".repeat(FRIENDBOT_BODY_LIMIT));
        let error = fund_against(400, body).await;
        assert_eq!(error.code(), "network.rpc_unreachable");
    }

    #[tokio::test]
    async fn a_refused_funding_request_reports_a_redacted_transport_error() {
        let FriendbotError {
            error,
            request_sent,
        } = send_friendbot_request(
            "http://funding-user:funding-secret@127.0.0.1:1/private-funding-path",
            FUNDED_ACCOUNT,
            "http://127.0.0.1:1",
        )
        .await
        .expect_err("a refused connection must fail");
        assert!(!request_sent);
        assert_eq!(error.code(), "network.rpc_unreachable");
        let WalletError::Network(NetworkError::RpcUnreachable { url, reason }) = error else {
            unreachable!()
        };
        assert_eq!(url, "http://127.0.0.1:1");
        for secret in [
            "http://",
            "https://",
            "funding-user",
            "funding-secret",
            "private-funding-path",
            FUNDED_ACCOUNT,
            "addr=",
        ] {
            assert!(
                !reason.contains(secret),
                "transport reason must be redacted: {reason}"
            );
        }
        assert!(!reason.is_empty());
    }

    /// The Friendbot received nothing when its own port is closed or the client
    /// refuses the scheme of its URL. It received the request when the RPC fails
    /// after a valid hash.
    #[tokio::test]
    async fn request_sent_follows_what_reached_the_friendbot() {
        use wiremock::{Mock, ResponseTemplate, matchers::any};

        const CLOSED: &str = "http://127.0.0.1:1";
        const NOT_HTTP: &str = "ftp://127.0.0.1/";
        let request_sent = async |url: &str| {
            let failure = send_friendbot_request(url, FUNDED_ACCOUNT, "not a URL")
                .await
                .expect_err("no case funds the account");
            (failure.request_sent, failure.to_string())
        };

        for url in [CLOSED, NOT_HTTP] {
            let (sent, text) = request_sent(url).await;
            assert!(!sent, "{url}: {text}");
        }
        let server = wiremock::MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "hash": SUCCESS_HASH })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let (sent, text) = request_sent(&server.uri()).await;
        assert!(sent, "{text}");
    }

    #[tokio::test]
    async fn mainnet_rejected_before_network_call() {
        let result = fund_with_friendbot(
            "https://friendbot.stellar.org",
            "GABC",
            MAINNET_PASSPHRASE,
            "http://127.0.0.1:1",
        )
        .await;
        assert!(
            matches!(
                result,
                Err(FriendbotError {
                    error: WalletError::Network(NetworkError::FriendbotMainnetForbidden),
                    request_sent: false,
                })
            ),
            "expected FriendbotMainnetForbidden, got: {result:?}"
        );
    }

    // ── funding-verification tests (account-present / account-absent) ────────

    /// A successful Friendbot HTTP response followed by the account becoming
    /// queryable on the FIRST verification poll succeeds immediately, with
    /// `funding_confirmed_after_ms` populated.
    #[tokio::test(flavor = "current_thread")]
    async fn verification_succeeds_when_account_is_immediately_present() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Respond, ResponseTemplate};

        struct DelayedEcho(EchoIdResponder, Duration);
        impl Respond for DelayedEcho {
            fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
                self.0.respond(request).set_delay(self.1)
            }
        }

        let address = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        let mock_server = MockServer::start().await;
        let expected_hash = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";
        let verify_delay = Duration::from_millis(25);

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hash": expected_hash,
                "_links": {}
            })))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(DelayedEcho(
                EchoIdResponder::new(serde_json::json!({
                    "entries": [
                        {
                            "key": account_ledger_key_xdr(address),
                            "xdr": account_entry_xdr(address, 100_000_000_000, 0),
                            "lastModifiedLedgerSeq": 100
                        }
                    ],
                    "latestLedger": 100
                })),
                verify_delay,
            ))
            .expect(1)
            .mount(&mock_server)
            .await;

        let result = fund_with_friendbot_allowing_loopback(
            &mock_server.uri(),
            address,
            TESTNET_PASSPHRASE_FOR_TESTS,
            &mock_server.uri(),
        )
        .await
        .expect("verification must succeed when the account is already present");

        assert_eq!(result.tx_hash, expected_hash);
        assert!(
            result.funding_confirmed_after_ms >= 20,
            "funding_confirmed_after_ms must reflect the verification poll delay, got {}ms",
            result.funding_confirmed_after_ms
        );
        mock_server.verify().await;
    }

    /// A successful Friendbot HTTP response, but the account NEVER becomes
    /// queryable on the RPC, exhausts the bounded verification window and
    /// returns `FriendbotFundingNotConfirmed` rather than a false success.
    #[tokio::test(flavor = "current_thread")]
    async fn verification_fails_when_account_never_becomes_present() {
        use stellar_agent_test_support::EchoIdResponder;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer};

        let address = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        let mock_server = MockServer::start().await;

        // Every verification poll gets a well-formed getLedgerEntries response
        // with NO entries; `fetch_account` maps that to `AccountNotFound`, so
        // the exhausted window reports genuine account absence.
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [],
                "latestLedger": 100
            })))
            .mount(&mock_server)
            .await;

        // Millisecond-scale injected schedule: same code path as the
        // production wrapper, without its ~30s of real backoff.
        let result = verify_funding_landed_with(
            &mock_server.uri(),
            address,
            3,
            &[Duration::from_millis(1), Duration::from_millis(1)],
        )
        .await;

        assert!(
            matches!(
                result,
                Err(WalletError::Network(
                    NetworkError::FriendbotFundingNotConfirmed { .. }
                ))
            ),
            "expected FriendbotFundingNotConfirmed after the bounded window, got: {result:?}"
        );
    }

    /// A persistently BROKEN RPC (every poll an unmatched 404 -> transport
    /// error, never a well-formed "no entries" response) exhausts the window
    /// and surfaces the transport error itself, so a misconfigured or
    /// unreachable RPC is not misreported as funding propagation lag.
    #[tokio::test(flavor = "current_thread")]
    async fn verification_surfaces_transport_error_over_not_confirmed() {
        use wiremock::MockServer;

        let address = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        // No mocks mounted at all: every poll gets wiremock's unmatched 404.
        let mock_server = MockServer::start().await;

        let result = verify_funding_landed_with(
            &mock_server.uri(),
            address,
            3,
            &[Duration::from_millis(1), Duration::from_millis(1)],
        )
        .await;

        assert!(
            result.is_err(),
            "verification against a broken RPC must not succeed, got: {result:?}"
        );
        assert!(
            !matches!(
                result,
                Err(WalletError::Network(
                    NetworkError::FriendbotFundingNotConfirmed { .. }
                ))
            ),
            "a persistent transport error must surface as itself, not as \
             FriendbotFundingNotConfirmed: {result:?}"
        );
    }

    /// Testnet passphrase, named distinctly from [`MAINNET_PASSPHRASE`] to
    /// keep the verification tests self-contained.
    const TESTNET_PASSPHRASE_FOR_TESTS: &str = "Test SDF Network ; September 2015";

    // ── validate_friendbot_url tests ──────────────────────────────────────────

    #[derive(Debug, Clone, Copy)]
    enum ExpectedFriendbotUrl {
        Ok,
        HostNotAllowed,
        NonHttps,
        InvalidUrl,
        CredentialsInUrl,
        AnyErr,
    }

    struct FriendbotUrlCase {
        name: &'static str,
        url: &'static str,
        expected: ExpectedFriendbotUrl,
        forbidden_in_error: &'static [&'static str],
    }

    fn assert_friendbot_url_case(case: &FriendbotUrlCase, result: &Result<(), FriendbotUrlError>) {
        let matched = match case.expected {
            ExpectedFriendbotUrl::Ok => result.is_ok(),
            ExpectedFriendbotUrl::HostNotAllowed => {
                matches!(result, Err(FriendbotUrlError::HostNotAllowed { .. }))
            }
            ExpectedFriendbotUrl::NonHttps => matches!(result, Err(FriendbotUrlError::NonHttps)),
            ExpectedFriendbotUrl::InvalidUrl => {
                matches!(result, Err(FriendbotUrlError::InvalidUrl))
            }
            ExpectedFriendbotUrl::CredentialsInUrl => {
                matches!(result, Err(FriendbotUrlError::CredentialsInUrl))
            }
            ExpectedFriendbotUrl::AnyErr => result.is_err(),
        };
        assert!(
            matched,
            "case {}: expected {:?} for {:?}, got {:?}",
            case.name, case.expected, case.url, result
        );
        if let Err(err) = result {
            let msg = err.to_string();
            for secret in case.forbidden_in_error {
                assert!(
                    !msg.contains(secret),
                    "case {}: error message must not reveal {secret:?}: {msg}",
                    case.name
                );
            }
        }
    }

    /// Pins production `validate_friendbot_url` checks across allow-listed hosts,
    /// scheme rules, userinfo redaction, host normalization, and malformed inputs.
    #[test]
    fn validate_friendbot_url_production_cases() {
        const CASES: &[FriendbotUrlCase] = &[
            FriendbotUrlCase {
                name: "allowlisted_testnet_host",
                url: "https://friendbot.stellar.org",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "allowlisted_futurenet_host",
                url: "https://friendbot-futurenet.stellar.org",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "non_allowlisted_host",
                url: "https://evil.example.com/friendbot",
                expected: ExpectedFriendbotUrl::HostNotAllowed,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "http_scheme",
                url: "http://friendbot.stellar.org",
                expected: ExpectedFriendbotUrl::NonHttps,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "malformed_url",
                url: "not-a-url",
                expected: ExpectedFriendbotUrl::InvalidUrl,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "allowlisted_host_with_path",
                url: "https://friendbot.stellar.org/some/path",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "allowlisted_host_in_path_only",
                url: "https://attacker.example.com/friendbot.stellar.org",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "loopback_rejected_in_production",
                url: "http://127.0.0.1:9999/friendbot",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "userinfo_username_only",
                url: "https://user@friendbot.stellar.org/",
                expected: ExpectedFriendbotUrl::CredentialsInUrl,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "userinfo_username_password",
                url: "https://user:pass@friendbot.stellar.org/",
                expected: ExpectedFriendbotUrl::CredentialsInUrl,
                forbidden_in_error: &[],
            },
            // Userinfo check fires before the allow-list check, and the error
            // message must not echo embedded credentials.
            FriendbotUrlCase {
                name: "userinfo_with_allowlisted_host_redacts_credentials",
                url: "https://attacker:secret@friendbot.stellar.org/?addr=G123",
                expected: ExpectedFriendbotUrl::CredentialsInUrl,
                forbidden_in_error: &["attacker", "secret"],
            },
            FriendbotUrlCase {
                name: "uppercase_host",
                url: "https://FRIENDBOT.STELLAR.ORG/",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "mixed_case_host",
                url: "https://FriendBot.Stellar.Org/",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            // WHATWG URL parsing preserves trailing dots, so host_str() fails
            // closed against the allow-list.
            FriendbotUrlCase {
                name: "trailing_dot_host",
                url: "https://friendbot.stellar.org./",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "default_https_port",
                url: "https://friendbot.stellar.org:443/",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            // Cyrillic 'о' (U+043E) normalizes via IDNA to punycode and fails
            // closed against the allow-list.
            FriendbotUrlCase {
                name: "idn_homograph_cyrillic",
                url: "https://friendb\u{043E}t.stellar.org/",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "ftp_scheme",
                url: "ftp://friendbot.stellar.org/",
                expected: ExpectedFriendbotUrl::NonHttps,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "file_scheme",
                url: "file:///etc/passwd",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "data_uri",
                url: "data:text/html,<script>alert(1)</script>",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "javascript_scheme",
                url: "javascript:alert(1)",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "empty_dot_host",
                url: "https://./path",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
        ];

        for case in CASES {
            let result = validate_friendbot_url(case.url);
            assert_friendbot_url_case(case, &result);
        }
    }

    /// Pins loopback-mode URL validation for local HTTP loopback hosts and
    /// rejection of non-allow-listed remote hosts.
    #[test]
    fn validate_friendbot_url_loopback_cases() {
        const CASES: &[FriendbotUrlCase] = &[
            FriendbotUrlCase {
                name: "loopback_ipv4_http",
                url: "http://127.0.0.1:9999/friendbot",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "loopback_localhost_http",
                url: "http://localhost:8888",
                expected: ExpectedFriendbotUrl::Ok,
                forbidden_in_error: &[],
            },
            FriendbotUrlCase {
                name: "non_loopback_non_allowlisted",
                url: "https://evil.example.com/friendbot",
                expected: ExpectedFriendbotUrl::AnyErr,
                forbidden_in_error: &[],
            },
        ];

        for case in CASES {
            let result = validate_friendbot_url_inner(case.url, true);
            assert_friendbot_url_case(case, &result);
        }
    }

    // ── default_friendbot_url unit tests ──────────────────────────────────────

    #[test]
    fn default_friendbot_url_testnet_returns_sdf_endpoint() {
        use stellar_agent_core::profile::caip2::Caip2;
        let url = default_friendbot_url(Caip2::Testnet);
        assert_eq!(
            url,
            Some("https://friendbot.stellar.org"),
            "testnet default must be the SDF testnet endpoint"
        );
    }

    #[test]
    fn default_friendbot_url_mainnet_returns_none() {
        use stellar_agent_core::profile::caip2::Caip2;
        let url = default_friendbot_url(Caip2::Mainnet);
        assert!(url.is_none(), "mainnet must have no default Friendbot URL");
    }

    /// Every default Friendbot URL returned by `default_friendbot_url` must be
    /// in the allow-list.  This mechanically asserts the by-construction
    /// invariant for all chain variants that return `Some`.
    #[test]
    fn default_friendbot_urls_are_all_in_allowlist() {
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            if let Some(default_url) = default_friendbot_url(chain) {
                assert!(
                    validate_friendbot_url(default_url).is_ok(),
                    "default friendbot URL for {:?} ({}) is NOT in the allow-list: \
                     this is a by-construction invariant violation",
                    chain,
                    default_url
                );
            }
        }
    }

    // ── reqwest-reason redaction hardening ───────────────────────────────────

    /// Verifies that the `redact_rpc_error` function strips `user:pass@` from
    /// a reqwest-style error string before it enters `RpcUnreachable.reason`.
    ///
    /// Credentials embedded in a URL that reqwest's `Display` may include must
    /// not reach the error envelope.
    #[test]
    fn reqwest_error_string_with_userinfo_is_redacted() {
        // Simulate a reqwest error Display that embeds a credentialed URL.
        let raw_error = "error sending request for url (https://user:s3cr3t@friendbot.stellar.org/?addr=GABC): connection refused";
        let redacted = redact_rpc_error(raw_error);

        assert!(
            !redacted.contains("s3cr3t"),
            "secret must be stripped from reason"
        );
        assert!(
            !redacted.contains("user:"),
            "username must be stripped from reason"
        );
        assert!(
            redacted.contains("friendbot.stellar.org"),
            "host must be preserved: {redacted}"
        );
        assert!(
            redacted.contains("connection refused"),
            "non-URL context must be preserved: {redacted}"
        );
    }

    #[test]
    fn reqwest_error_string_without_url_is_unchanged() {
        let raw_error = "operation timed out after 30s";
        let redacted = redact_rpc_error(raw_error);
        assert_eq!(
            redacted, raw_error,
            "plain error strings must pass through unchanged"
        );
    }
}
