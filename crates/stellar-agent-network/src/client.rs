//! Typed wrapper around `stellar-rpc-client::Client` that maps upstream errors
//! into the `WalletError` taxonomy.
//!
//! `StellarRpcClient` is the single network boundary for all account queries
//! and transaction submissions.  Horizon REST is not used; all data access
//! routes through Stellar RPC.

use http::{HeaderMap, HeaderName, HeaderValue};
use jsonrpsee_core::ClientError;
use jsonrpsee_core::client::ClientT;
use jsonrpsee_core::params::ObjectParams;
use stellar_agent_core::error::{NetworkError, ReportedPassphrase, ValidationError, WalletError};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::schema::{
    RpcCredentialDefect, RpcCredentialPlacement, check_placed_rpc_credential,
    check_rpc_credential_placement,
};
use stellar_rpc_client::{
    Client, GetHealthResponse, GetLedgerEntriesResponse, GetTransactionResponseRaw,
    SimulateTransactionResponse,
};
use stellar_xdr::{LedgerKey, TransactionEnvelope, TransactionResultResult};
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use crate::endpoint_identity::{
    EndpointIdentity, SigningLedgerObservation, check_protocol_version_for_protection,
};
use crate::fees::FeeStatsView;
use crate::redact::{quote_server_text, redact_url_authority};
use crate::retry::{
    RetryPolicy, is_retryable_identity_error, is_retryable_poll_error, rejected_credential_status,
    retry_with_backoff,
};
use crate::submit::{MAINNET_PASSPHRASE, RECHECK_INTERVAL, sleep_before_next_poll};
use crate::transaction_record::TransactionRecord;
use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_xdr_limits::{XDR_DECODE_MAX_DEPTH, untrusted_decode_limits};

/// The text that replaces a credential in an error or log text.
const REDACTED_CREDENTIAL: &str = "[redacted]";

/// The shortest token after a header value's scheme prefix that the scrub
/// removes on its own. Shorter tokens are common words that would garble
/// unrelated text.
const MIN_SCRUBBED_HEADER_TOKEN_BYTES: usize = 8;

/// The endpoint a client sends to: the configured URL, which never holds the
/// keyring credential, and the forms of that credential that the client's
/// error texts must not carry.
///
/// The credential forms are the stored value, the form-urlencoded value of a
/// query placement, and the percent-encoded segment of a path placement. A
/// header value with a scheme prefix adds the token after the first space
/// when it holds at least [`MIN_SCRUBBED_HEADER_TOKEN_BYTES`] bytes. Each
/// form lives in a [`Zeroizing`] holder.
///
/// Every error the client builds from transport or server text passes
/// [`RpcEndpoint::scrub`]: each credential form is replaced first, then the
/// text goes through [`quote_server_text`]. That step keeps only the host and
/// port of every URL, escapes control and non-ASCII characters, cuts the text
/// at [`crate::redact::MAX_SERVER_TEXT_CHARS`] characters, and quotes it.
pub(crate) struct RpcEndpoint {
    url: String,
    secrets: Vec<Zeroizing<String>>,
}

impl RpcEndpoint {
    /// An endpoint without a credential.
    pub(crate) fn plain(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            secrets: Vec::new(),
        }
    }

    /// An endpoint whose requests carry `value` at `placement`. The value
    /// itself is kept as one of the credential forms.
    fn credentialed(
        url: &str,
        value: Zeroizing<String>,
        placement: &RpcCredentialPlacement,
    ) -> Self {
        let mut secrets = Vec::with_capacity(2);
        match placement {
            RpcCredentialPlacement::Query { .. } => secrets.push(Zeroizing::new(
                url::form_urlencoded::byte_serialize(value.as_bytes()).collect(),
            )),
            RpcCredentialPlacement::Path {} => {
                if let Some(segment) = encoded_path_segment(&value) {
                    secrets.push(segment);
                }
            }
            RpcCredentialPlacement::Header { .. } => {
                if let Some((_, token)) = value.split_once(' ')
                    && token.len() >= MIN_SCRUBBED_HEADER_TOKEN_BYTES
                {
                    secrets.push(Zeroizing::new(token.to_owned()));
                }
            }
            // A placement kind this client does not build refuses in
            // `with_credential`, so only the stored value applies.
            _ => {}
        }
        secrets.push(value);
        // Longer forms first, so a shorter form inside a longer one never
        // leaves a fragment of the longer one behind.
        secrets.sort_by_key(|form| std::cmp::Reverse(form.len()));
        secrets.dedup();
        Self {
            url: url.to_owned(),
            secrets,
        }
    }

    /// The configured endpoint URL, without the keyring credential.
    pub(crate) fn as_str(&self) -> &str {
        &self.url
    }

    /// The configured URL redacted to scheme, host, and port.
    pub(crate) fn authority(&self) -> String {
        redact_url_authority(&self.url)
    }

    /// Replaces every credential form in `text`, leaving URLs as they are.
    fn redact_credential(&self, text: &str) -> String {
        let mut out = Zeroizing::new(text.to_owned());
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = Zeroizing::new(out.replace(secret.as_str(), REDACTED_CREDENTIAL));
            }
        }
        out.as_str().to_owned()
    }

    /// Replaces every credential form in `text`, then renders the result
    /// with [`quote_server_text`].
    ///
    /// The credential forms go first, so the bound of [`quote_server_text`]
    /// never cuts a credential or a URL in half and leaves the other half
    /// behind.
    pub(crate) fn scrub(&self, text: &str) -> String {
        quote_server_text(&self.redact_credential(text))
    }

    /// [`Self::scrub`] applied to the display of `error`.
    pub(crate) fn scrub_display(&self, error: &impl std::fmt::Display) -> String {
        self.scrub(&Zeroizing::new(error.to_string()))
    }
}

/// The percent-encoded form the URL path takes for `value` as one segment.
fn encoded_path_segment(value: &str) -> Option<Zeroizing<String>> {
    let mut probe = Url::parse("http://segment.invalid/").ok()?;
    probe.path_segments_mut().ok()?.clear().push(value);
    let encoded = Zeroizing::new(String::from(probe));
    encoded
        .strip_prefix("http://segment.invalid/")
        .map(|segment| Zeroizing::new(segment.to_owned()))
}

/// What the endpoint reports about one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionStatusView {
    /// The `getTransaction` status string: `SUCCESS`, `FAILED` or
    /// `NOT_FOUND`. A `NOT_FOUND` from an endpoint whose retention window no
    /// longer covers the submission proves nothing about the transaction.
    pub status: String,
    /// The ledger the transaction confirmed in, when it did.
    pub ledger: Option<u32>,
}

/// A typed wrapper around the `stellar-rpc-client` JSON-RPC transport.
///
/// Wraps `stellar_rpc_client::Client` and converts upstream errors into
/// [`WalletError`] variants, providing a single stable error surface for all
/// network operations in this workspace.
///
/// # Construction
///
/// Use [`StellarRpcClient::new`] with the full RPC URL (e.g.
/// `"https://soroban-testnet.stellar.org"`), or
/// [`StellarRpcClient::with_credential`] for an endpoint that requires a
/// provider credential. The URL is validated at construction time.
///
/// The type implements neither `Debug` nor `Clone`: the inner transport
/// prints its target URL, which holds a query or path credential, and a
/// credential is never copied out of the client.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::StellarRpcClient;
///
/// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org")
///     .expect("valid URL");
/// ```
#[non_exhaustive]
pub struct StellarRpcClient {
    pub(crate) inner: std::sync::Arc<Client>,
    pub(crate) url: std::sync::Arc<RpcEndpoint>,
    id: u64,
    pub(crate) sent_envelope: Option<std::sync::Mutex<Option<String>>>,
    #[cfg(test)]
    identity_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// The next client identity; every construction takes one, so two clients
/// of one process never share an identity.
static NEXT_CLIENT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_client_id() -> u64 {
    NEXT_CLIENT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl StellarRpcClient {
    /// Tracks the latest signed submission on a client dedicated to one operation,
    /// even if an enclosing deadline cancels the submission future.
    pub fn track_submissions(&mut self) {
        self.sent_envelope = Some(std::sync::Mutex::default());
    }

    /// The local envelope hash of the latest tracked send.
    #[must_use]
    pub fn sent_envelope(&self) -> Option<String> {
        self.sent_envelope
            .as_ref()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Constructs a new `StellarRpcClient` connected to `url`.
    ///
    /// The URL is validated by the underlying JSON-RPC transport.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::Network`] wrapping
    /// [`NetworkError::RpcUnreachable`] if `url` fails to parse as a valid
    /// HTTP/HTTPS URI.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::StellarRpcClient;
    ///
    /// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org");
    /// assert!(client.is_ok());
    /// ```
    pub fn new(url: &str) -> Result<Self, WalletError> {
        #[cfg(feature = "test-hooks")]
        CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let endpoint = RpcEndpoint::plain(url);
        let inner = Client::new(url).map_err(|e| construction_failure(&endpoint, &e))?;
        Ok(Self {
            inner: std::sync::Arc::new(inner),
            url: std::sync::Arc::new(endpoint),
            id: next_client_id(),
            sent_envelope: None,
            #[cfg(test)]
            identity_requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    pub(crate) fn share_for_witness(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            url: self.url.clone(),
            id: self.id,
            sent_envelope: None,
            #[cfg(test)]
            identity_requests: self.identity_requests.clone(),
        }
    }

    /// The URL the transport sends requests to, which a test transport
    /// route sets apart from [`Self::url`].
    #[cfg(test)]
    pub(crate) fn transport_base_url(&self) -> &str {
        self.inner.base_url()
    }

    /// The number of `getNetwork` identity probe attempts started through this client.
    #[cfg(test)]
    pub(crate) fn identity_requests(&self) -> usize {
        self.identity_requests
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn with_test_transport(
        endpoint_url: &str,
        transport_url: &str,
    ) -> Result<Self, WalletError> {
        #[cfg(feature = "test-hooks")]
        CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let endpoint = RpcEndpoint::plain(endpoint_url);
        let inner =
            Client::new(transport_url).map_err(|error| construction_failure(&endpoint, &error))?;
        Ok(Self {
            inner: std::sync::Arc::new(inner),
            url: std::sync::Arc::new(endpoint),
            id: next_client_id(),
            sent_envelope: None,
            #[cfg(test)]
            identity_requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Constructs a client whose every request carries the provider
    /// credential `value` at `placement`.
    ///
    /// The value and the placement are checked again here: the value with
    /// [`check_placed_rpc_credential`], the placement with
    /// [`check_rpc_credential_placement`]. The transport sends a URL password
    /// as Basic authentication, so a URL with a username or password is
    /// refused.
    ///
    /// - A header placement sends `value` as the value of the named header,
    ///   marked sensitive so that its `Debug` form hides it, on the URL as
    ///   given.
    /// - A query placement appends `name=value` to the query, form-urlencoded.
    /// - A path placement appends `value` to the path as one percent-encoded
    ///   segment. A configured path ending in `/`, a bare host included,
    ///   keeps a trailing slash after the segment: `https://h/` becomes
    ///   `https://h/KEY/` and `https://h/v2` becomes `https://h/v2/KEY`.
    ///
    /// [`Self::url`] returns `url` as given, never the URL with the
    /// credential. Every error the client returns has the credential forms
    /// replaced before URLs are redacted (see the type's error contract).
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialUnusable`] when the value or the
    ///   placement breaks its rules, or `url` carries a username or password.
    /// - [`NetworkError::RpcUnreachable`] when `url` does not parse as an
    ///   HTTP or HTTPS URL. The error carries only the URL's authority.
    pub fn with_credential(
        url: &str,
        placement: &RpcCredentialPlacement,
        value: Zeroizing<String>,
    ) -> Result<Self, WalletError> {
        #[cfg(feature = "test-hooks")]
        CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let unusable =
            |reason| WalletError::Network(NetworkError::RpcCredentialUnusable { reason });
        check_placed_rpc_credential(&value, placement).map_err(unusable)?;
        check_rpc_credential_placement(placement)
            .map_err(|_| unusable(RpcCredentialDefect::Placement))?;
        let invalid_url = |reason: String| {
            WalletError::Network(NetworkError::RpcUnreachable {
                url: redact_url_authority(url),
                reason,
            })
        };
        let parsed = Url::parse(url).map_err(|e| invalid_url(format!("invalid URL: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(unusable(RpcCredentialDefect::Userinfo));
        }
        let built = match placement {
            RpcCredentialPlacement::Header { name } => {
                let name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| unusable(RpcCredentialDefect::Placement))?;
                let mut header = HeaderValue::from_str(&value)
                    .map_err(|_| unusable(RpcCredentialDefect::ControlCharacter))?;
                header.set_sensitive(true);
                let mut headers = HeaderMap::new();
                headers.insert(name, header);
                Client::new_with_headers(url, headers)
            }
            RpcCredentialPlacement::Query { name } => {
                let mut target = parsed;
                target.query_pairs_mut().append_pair(name, &value);
                let target = Zeroizing::new(String::from(target));
                Client::new(&target)
            }
            RpcCredentialPlacement::Path {} => {
                let trailing_slash = parsed.path().ends_with('/');
                let mut target = parsed;
                {
                    let mut segments = target.path_segments_mut().map_err(|()| {
                        invalid_url("the URL has no path to carry the credential".to_owned())
                    })?;
                    segments.pop_if_empty().push(&value);
                    if trailing_slash {
                        segments.push("");
                    }
                }
                let target = Zeroizing::new(String::from(target));
                Client::new(&target)
            }
            _ => return Err(unusable(RpcCredentialDefect::Placement)),
        };
        let endpoint = RpcEndpoint::credentialed(url, value, placement);
        let inner = built.map_err(|e| construction_failure(&endpoint, &e))?;
        Ok(Self {
            inner: std::sync::Arc::new(inner),
            url: std::sync::Arc::new(endpoint),
            id: next_client_id(),
            sent_envelope: None,
            #[cfg(test)]
            identity_requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// The client's process-unique identity, assigned at construction.
    ///
    /// The [`EndpointIdentity`] this client produces carries it, so a fact
    /// established through one client is never taken for one established
    /// through another, even against the same endpoint.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Returns the configured RPC endpoint URL of this client.
    ///
    /// This is the URL passed to the constructor, never a URL with a keyring
    /// credential interpolated into its query or path.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::StellarRpcClient;
    ///
    /// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org").unwrap();
    /// assert_eq!(client.url(), "https://soroban-testnet.stellar.org");
    /// ```
    #[must_use]
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    /// Preserves the raw error for witness-specific refusal and retry classification.
    #[allow(
        clippy::result_large_err,
        reason = "the witness classifies the raw transport error before mapping it"
    )]
    pub(crate) async fn witness_ledger_entries(
        &self,
        keys: &[LedgerKey],
    ) -> Result<GetLedgerEntriesResponse, stellar_rpc_client::Error> {
        self.inner.get_ledger_entries(keys).await
    }

    /// Fetches one or more ledger entries by key via `getLedgerEntries`.
    ///
    /// A thin public wrapper around `stellar_rpc_client::Client::get_ledger_entries`
    /// so callers outside `stellar-agent-network` do not need access to the
    /// private `inner` field.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when the request fails otherwise.
    ///
    /// The `url` field of both is authority-only (scheme://host\[:port\]).
    pub async fn get_ledger_entries(
        &self,
        keys: &[LedgerKey],
    ) -> Result<GetLedgerEntriesResponse, NetworkError> {
        self.inner
            .get_ledger_entries(keys)
            .await
            .map_err(|e| rpc_call_error(&self.url, GET_LEDGER_ENTRIES_FAILED, &e))
    }

    /// Fetches Stellar RPC `getFeeStats` and maps it to [`FeeStatsView`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::RpcCredentialRejected`] when the endpoint
    /// answers HTTP 401 or 403, [`NetworkError::RpcUnreachable`] on other
    /// transport or RPC failures, or [`NetworkError::RpcResponseMalformed`]
    /// when the response cannot be mapped.  The `url` field in endpoint errors
    /// is authority-only (scheme://host\[:port\]).
    pub async fn get_fee_stats(&self) -> Result<FeeStatsView, NetworkError> {
        let response = self
            .inner
            .get_fee_stats()
            .await
            .map_err(|e| rpc_call_error(&self.url, "", &e))?;
        FeeStatsView::from_rpc(&response)
    }

    /// Fetches Stellar RPC `getHealth` and returns the raw [`GetHealthResponse`].
    ///
    /// The response includes `oldest_ledger` (the retention floor) and
    /// `ledger_retention_window`. The retention-aware polling logic in
    /// `idempotent_submit` uses `oldest_ledger` to detect when a transaction
    /// has fallen outside the RPC retention window.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when the request fails otherwise.
    ///
    /// The `url` field of both is authority-only (scheme://host\[:port\]).
    pub async fn get_health(&self) -> Result<GetHealthResponse, NetworkError> {
        self.inner
            .get_health()
            .await
            .map_err(|e| rpc_call_error(&self.url, GET_HEALTH_FAILED, &e))
    }

    /// Fetches Stellar RPC `getHealth`, retrying transport failures until
    /// `deadline`.
    ///
    /// The retries follow the classification of
    /// [`Self::endpoint_identity`]: a transport failure or a JSON-RPC error
    /// object is retried with bounded exponential backoff under `deadline`,
    /// the caller's own deadline. An answer whose JSON does not deserialize,
    /// for example one without `ledgerRetentionWindow`, is not retried, and
    /// neither is an HTTP 401 or 403 answer. A body that starts with neither
    /// `{` nor `[` counts as a transport failure and is retried. The answer is returned as
    /// received; judging its `status` is the caller's part.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when no attempt succeeds before
    ///   `deadline` or the retries run out, or when the answer does not
    ///   deserialize. The reason is scrubbed of credential-bearing URLs.
    ///
    /// The `url` field of both is authority-only.
    pub async fn get_health_within(
        &self,
        deadline: Instant,
    ) -> Result<GetHealthResponse, NetworkError> {
        let policy = RetryPolicy::default();
        retry_with_backoff(&policy, deadline, is_retryable_identity_error, || async {
            self.inner.get_health().await
        })
        .await
        .map_err(|e| rpc_call_error(&self.url, GET_HEALTH_FAILED, &e))
    }

    /// Reads the endpoint's latest ledger sequence within `deadline`.
    ///
    /// Sends at most one `getLatestLedger` request. An already-ended `deadline`
    /// refuses before polling, and an answer that arrives when
    /// `Instant::now() >= deadline` refuses even when the RPC response succeeded.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when `deadline` has ended before or
    ///   upon completion, or the request fails otherwise. The reason is scrubbed
    ///   of credential-bearing URLs.
    ///
    /// The `url` field of both is authority-only.
    pub async fn read_latest_ledger(&self, deadline: Instant) -> Result<u32, NetworkError> {
        crate::operational::await_before_deadline(deadline, self.witness_latest_ledger())
            .await
            .ok_or_else(|| NetworkError::RpcUnreachable {
                url: self.redacted_url(),
                reason: LATEST_LEDGER_DEADLINE_ELAPSED.to_owned(),
            })?
            .map(|response| response.sequence)
            .map_err(|e| rpc_call_error(&self.url, GET_LATEST_LEDGER_FAILED, &e))
    }

    /// Reads the latest ledger as [`Self::read_latest_ledger`] does, for a
    /// caller that treats the read as part of the endpoint's readiness.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::EndpointNotReady`] for every failure of the read,
    /// an HTTP 401 or 403 answer included, as the readiness check does.
    pub async fn latest_ledger_within(&self, deadline: Instant) -> Result<u32, WalletError> {
        self.read_latest_ledger(deadline).await.map_err(|error| {
            crate::operational::not_ready(crate::operational::network_failure_reason(
                error,
                GET_LATEST_LEDGER_FAILED,
            ))
        })
    }

    /// Simulates `envelope` through Stellar RPC `simulateTransaction`.
    ///
    /// The request carries the envelope as given and no `authMode` field, so
    /// the endpoint applies its own default mode. The answer is returned as
    /// received, except that its `error` string holds the scrubbed form of the
    /// endpoint's text (see [`quote_server_text`]); every check of its content
    /// is the caller's part.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when the envelope does not encode,
    ///   the request fails otherwise, or the answer does not deserialize. The
    ///   reason is scrubbed of credential-bearing URLs.
    ///
    /// The `url` field of both is authority-only.
    pub async fn simulate_transaction_envelope(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, NetworkError> {
        crate::retry::retry_preflight_busy(None, || self.witness_simulate(envelope))
            .await
            .map_err(|e| match e {
                crate::retry::BusyRetryError::Rpc(e) => {
                    rpc_call_error(&self.url, SIMULATE_TRANSACTION_FAILED, &e)
                }
                crate::retry::BusyRetryError::Expired => rpc_call_error(
                    &self.url,
                    SIMULATE_TRANSACTION_FAILED,
                    &stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Custom(
                        "deadline elapsed".to_owned(),
                    )),
                ),
            })
    }

    /// Simulates `envelope` with busy retries bounded by `deadline`, running
    /// `before_attempt` immediately before the first request and each retry.
    ///
    /// If `before_attempt` returns `Err(error)`, no request is sent for that
    /// attempt, retries stop immediately without sleeping, and `Err(error)` is
    /// returned. If `deadline` expires before polling, in flight, or at the
    /// exact deadline tick, returns `Ok(None)`. Otherwise returns
    /// `Ok(Some(result))`.
    ///
    /// # Errors
    ///
    /// Returns the caller's guard error `E` whenever `before_attempt` refuses
    /// an attempt.
    pub async fn simulate_transaction_envelope_within<E>(
        &self,
        envelope: &TransactionEnvelope,
        deadline: Instant,
        mut before_attempt: impl FnMut() -> Result<(), E>,
    ) -> Result<Option<Result<SimulateTransactionResponse, NetworkError>>, E> {
        let mut guard_error: Option<E> = None;
        let answer = crate::operational::await_before_deadline(
            deadline,
            crate::retry::retry_preflight_busy(Some(deadline), || {
                let halted = match before_attempt() {
                    Ok(()) => None,
                    Err(error) => {
                        guard_error = Some(error);
                        Some(stellar_rpc_client::Error::JsonRpc(
                            jsonrpsee_core::ClientError::Custom(
                                "attempt refused by caller guard".to_owned(),
                            ),
                        ))
                    }
                };
                async move {
                    if let Some(error) = halted {
                        return Err(error);
                    }
                    self.witness_simulate(envelope).await
                }
            }),
        )
        .await;
        if let Some(error) = guard_error {
            return Err(error);
        }
        match answer {
            None | Some(Err(crate::retry::BusyRetryError::Expired)) => Ok(None),
            Some(Ok(response)) => Ok(Some(Ok(response))),
            Some(Err(crate::retry::BusyRetryError::Rpc(error))) => Ok(Some(Err(rpc_call_error(
                &self.url,
                SIMULATE_TRANSACTION_FAILED,
                &error,
            )))),
        }
    }

    /// Simulates `envelope` as [`Self::simulate_transaction_envelope`] does
    /// and keeps the raw error, so the cross-check witness classifies a
    /// credential refusal, a transport fault, and an unusable answer before
    /// it maps them.
    ///
    /// The request is the same: the envelope as given and no `authMode`
    /// field. The answer's `error` string holds the scrubbed form of the
    /// endpoint's text.
    /// [`Self::simulate_transaction_envelope`] supplies busy retries around this single request.
    #[allow(
        clippy::result_large_err,
        reason = "the witness classifies the raw transport error before mapping it"
    )]
    pub(crate) async fn witness_simulate(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, stellar_rpc_client::Error> {
        let mut response = self
            .inner
            .simulate_transaction_envelope(envelope, None)
            .await?;
        // The answer's `error` is the endpoint's own text. It reaches callers
        // scrubbed: no credential form, each URL as host and port, control and
        // non-ASCII characters escaped, bounded, and quoted.
        if let Some(error) = response.error.as_mut() {
            *error = self.url.scrub(error);
        }
        Ok(response)
    }

    /// Reads the endpoint's latest ledger and keeps the raw error, so the
    /// cross-check witness classifies it as it classifies
    /// [`Self::witness_simulate`]'s.
    ///
    /// The request is `getLatestLedger` with no parameters. Its `sequence`
    /// bounds the ledger a payment's signature expiration derives from where
    /// no oracle simulation runs.
    #[allow(
        clippy::result_large_err,
        reason = "the witness classifies the raw transport error before mapping it"
    )]
    pub(crate) async fn witness_latest_ledger(
        &self,
    ) -> Result<stellar_rpc_client::GetLatestLedgerResponse, stellar_rpc_client::Error> {
        self.inner.get_latest_ledger().await
    }

    /// Asks the endpoint what became of one transaction.
    ///
    /// Returns the `getTransaction` status string (`SUCCESS`, `FAILED`,
    /// `NOT_FOUND`) and the ledger it confirmed in, when there is one, both
    /// read as received through [`Self::get_transaction_raw`]. No XDR field
    /// of the response is decoded, so the answer does not depend on the
    /// endpoint's result or meta encoding. This is the read a reconciliation
    /// surface makes on a transaction hash it holds.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping
    ///   [`ValidationError::ConfigInvalid`] for component `tx_hash` when
    ///   `tx_hash_hex` is not 64 hexadecimal characters. No request is sent, and
    ///   the text leaves the value out.
    /// - [`WalletError::Network`] wrapping an error of
    ///   [`Self::get_transaction_raw`] when the request fails.
    pub async fn get_transaction_status(
        &self,
        tx_hash_hex: &str,
    ) -> Result<TransactionStatusView, WalletError> {
        let bytes = stellar_agent_core::hex::decode_hex32(tx_hash_hex).map_err(|_| {
            WalletError::Validation(ValidationError::ConfigInvalid {
                component: "tx_hash",
                reason: "not 64 hexadecimal characters".to_owned(),
            })
        })?;
        let record = self.get_transaction_raw(&stellar_xdr::Hash(bytes)).await?;
        Ok(TransactionStatusView {
            status: record.status().to_owned(),
            ledger: record.ledger(),
        })
    }

    /// Fetches one transaction via `getTransaction` without decoding any XDR.
    ///
    /// The response is read into a [`TransactionRecord`]: status, ledger,
    /// created-at and transaction hash as received, and the XDR fields decoded
    /// only by the accessor that needs them, under the wallet's untrusted
    /// decode limits.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] when the endpoint answers
    ///   HTTP 401 or 403.
    /// - [`NetworkError::RpcUnreachable`] when the request fails otherwise or
    ///   the response body is not a `getTransaction` result.
    ///
    /// The `url` field of both is authority-only.
    pub async fn get_transaction_raw(
        &self,
        hash: &stellar_xdr::Hash,
    ) -> Result<TransactionRecord, NetworkError> {
        self.get_transaction_record(hash)
            .await
            .map_err(|e| rpc_call_error(&self.url, GET_TRANSACTION_FAILED, &e))
    }

    /// Asks for one transaction until the endpoint knows it or `deadline`
    /// passes.
    ///
    /// An endpoint that is a ledger behind answers `NOT_FOUND` for a confirmed
    /// transaction. After that status, and after an error the confirmation
    /// poll retries, the next request starts [`RECHECK_INTERVAL`] later. Every
    /// other status and error returns at once. At `deadline` the last answer
    /// returns, so the record can still have the status `NOT_FOUND`.
    ///
    /// # Errors
    ///
    /// The error [`Self::get_transaction_raw`] returns, for the last request
    /// that ended before `deadline`; an HTTP 401 or 403 answer is asked again
    /// like every other failed request. When no request ended before
    /// `deadline`, [`NetworkError::RpcUnreachable`] whose reason names the
    /// deadline.
    pub async fn await_transaction(
        &self,
        hash: &stellar_xdr::Hash,
        deadline: Instant,
    ) -> Result<TransactionRecord, NetworkError> {
        let mut last = Err(NetworkError::RpcUnreachable {
            url: self.redacted_url(),
            reason: TRANSACTION_DEADLINE_ELAPSED.to_owned(),
        });
        while let Some(answer) =
            crate::operational::await_before_deadline(deadline, self.get_transaction_record(hash))
                .await
        {
            let ask_again = match &answer {
                Ok(record) => record.status() == "NOT_FOUND",
                Err(e) => is_retryable_poll_error(e),
            };
            last = answer.map_err(|e| rpc_call_error(&self.url, GET_TRANSACTION_FAILED, &e));
            if !ask_again {
                break;
            }
            sleep_before_next_poll(RECHECK_INTERVAL, deadline).await;
        }
        last
    }

    /// Issues `getTransaction` through the RPC client's JSON-RPC transport
    /// and deserializes the raw response, decoding no XDR.
    ///
    /// The `hash` parameter is inserted the way `stellar-rpc-client` inserts
    /// it (64 lowercase hex). Every failure is a jsonrpsee
    /// [`ClientError`] wrapped as
    /// [`stellar_rpc_client::Error::JsonRpc`]: a transport failure, a JSON-RPC
    /// error object, or a body that does not deserialize (`ParseError`). The
    /// poll loops classify errors with
    /// [`crate::retry::is_retryable_poll_error`], which treats every
    /// `JsonRpc` error as retryable.
    #[allow(
        clippy::result_large_err,
        reason = "the poll loops classify this error with is_retryable_poll_error, which takes the RPC client's own error type"
    )]
    pub(crate) async fn get_transaction_record(
        &self,
        hash: &stellar_xdr::Hash,
    ) -> Result<TransactionRecord, stellar_rpc_client::Error> {
        let mut params = ObjectParams::new();
        params
            .insert("hash", hash)
            .map_err(|e| stellar_rpc_client::Error::JsonRpc(ClientError::ParseError(e)))?;
        let raw: GetTransactionResponseRaw = self
            .inner
            .client()
            .request("getTransaction", params)
            .await
            .map_err(stellar_rpc_client::Error::JsonRpc)?;
        Ok(TransactionRecord::from_raw(raw))
    }

    pub(crate) async fn recovery_transaction(
        &self,
        hash: &stellar_xdr::Hash,
    ) -> Result<ObservedTransaction, RecoveryReadError> {
        let mut params = ObjectParams::new();
        params
            .insert("hash", hash)
            .map_err(|_| RecoveryReadError::Shape)?;
        let answer: serde_json::Value = self
            .inner
            .client()
            .request("getTransaction", params)
            .await
            .map_err(stellar_rpc_client::Error::JsonRpc)?;
        ObservedTransaction::from_json(&answer).ok_or(RecoveryReadError::Shape)
    }

    pub(crate) async fn recovery_health(&self) -> Result<ObservedHealth, RecoveryReadError> {
        let answer: serde_json::Value = self
            .inner
            .client()
            .request("getHealth", ObjectParams::new())
            .await
            .map_err(stellar_rpc_client::Error::JsonRpc)?;
        ObservedHealth::from_json(&answer).ok_or(RecoveryReadError::Shape)
    }

    /// One `getNetwork` request, checked under `requirements` as
    /// [`Self::read_identity`] checks it.
    pub(crate) async fn recovery_identity_for(
        &self,
        requirements: ProtectionRequirements,
    ) -> Result<EndpointIdentity, RecoveryReadError> {
        let network = self.inner.get_network().await?;
        self.validate_read_identity(&network, requirements)
            .map_err(RecoveryReadError::Validation)
    }

    /// Checks that the endpoint serves the actual chain of `requirements`,
    /// for a read that grants no write authority.
    ///
    /// The `getNetwork` request, retries and `deadline` of
    /// [`Self::endpoint_identity`]. Mainnet requires the mainnet passphrase and
    /// a supported protocol in both builds. Testnet refuses an endpoint that
    /// reports mainnet, then any other passphrase, then applies the protocol
    /// rule of its protection setting: strict when protected, a warning
    /// otherwise.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::endpoint_identity`], and
    /// [`NetworkError::UnsupportedProtocolVersion`] on mainnet or protected
    /// testnet.
    pub(crate) async fn read_identity(
        &self,
        requirements: ProtectionRequirements,
        deadline: Instant,
    ) -> Result<EndpointIdentity, WalletError> {
        let network = self
            .reported_network(&RetryPolicy::default(), deadline)
            .await?;
        self.validate_read_identity(&network, requirements)
    }

    fn validate_read_identity(
        &self,
        network: &stellar_rpc_client::GetNetworkResponse,
        requirements: ProtectionRequirements,
    ) -> Result<EndpointIdentity, WalletError> {
        // Mainnet requirements are always protected.
        let chain = requirements.chain();
        self.validate_identity(
            network,
            chain.network_passphrase(),
            !chain.is_mainnet(),
            requirements.is_protected(),
        )
    }

    /// Issues `sendTransaction` for `envelope` through the RPC client's
    /// JSON-RPC transport and returns the endpoint's answer as received, its
    /// status included.
    ///
    /// The request is the one `stellar_rpc_client::Client::send_transaction`
    /// builds: the envelope as base64 XDR under the `transaction` parameter. The
    /// client's depth limit equals [`XDR_DECODE_MAX_DEPTH`]. A request that
    /// produced no answer is reported the way that method reports it,
    /// `TransactionSubmissionFailed` prefixed with `No status yet:`, so the
    /// submit layer's classification of a failure without an answer holds
    /// for both. The caller reads the status.
    #[allow(
        clippy::result_large_err,
        reason = "the send retry classifies this error with is_retryable_send_error, which takes the RPC client's own error type"
    )]
    pub(crate) async fn send_transaction_response(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<stellar_rpc_client::SendTransactionResponse, stellar_rpc_client::Error> {
        let mut params = ObjectParams::new();
        params.insert(
            "transaction",
            stellar_xdr::WriteXdr::to_xdr_base64(
                envelope,
                stellar_xdr::Limits::depth(XDR_DECODE_MAX_DEPTH),
            )?,
        )?;
        #[cfg(feature = "test-hooks")]
        record_send_attempt_for_test();
        self.inner
            .client()
            .request("sendTransaction", params)
            .await
            .map_err(|err| {
                stellar_rpc_client::Error::TransactionSubmissionFailed(format!(
                    "No status yet:\n {err:#?}"
                ))
            })
    }

    /// Asks the endpoint which network it serves and which protocol it runs,
    /// and returns that identity once it passes every check.
    ///
    /// This serves the paths that sign or send: the target network is a
    /// property of the endpoint, not of the caller's declaration, so the two
    /// must be shown to agree first. The submit layer runs it on the client
    /// instance that sends, so no second connection can answer for a
    /// different endpoint.
    ///
    /// One `getNetwork` request answers both questions. Transport failures
    /// are retried with bounded exponential backoff under `deadline`, the
    /// caller's own deadline, using the classification of `sendTransaction`
    /// (`is_retryable_send_error`)
    /// with two exceptions: an answer whose JSON does not deserialize, for
    /// example one without `protocolVersion`, is not retried, and neither is
    /// an HTTP 401 or 403 answer, which no retry changes. A body that starts
    /// with neither `{` nor `[` counts as a transport failure and is retried.
    /// A passphrase mismatch is not retried either.
    ///
    /// The checks run in this order: an endpoint reporting the mainnet
    /// passphrase is refused whatever `expected_passphrase` is, then a
    /// passphrase other than `expected_passphrase` is refused, then the
    /// reported protocol is checked against [`crate::SUPPORTED_PROTOCOL_VERSIONS`].
    /// Matching testnet and custom passphrases warn outside that range in both builds.
    /// This compatibility entry has no profile protection input.
    /// Profile callers use [`Self::probe_endpoint`] for protected-testnet enforcement.
    ///
    /// The check is fail-closed: an endpoint whose identity cannot be
    /// established is refused rather than replaced by the caller's
    /// declaration.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::RpcCredentialRejected`] if the endpoint answers
    ///   HTTP 401 or 403, with that status and the endpoint's authority.
    /// - [`NetworkError::EndpointIdentityUnavailable`] if the request does not
    ///   complete within `deadline`, fails for any reason other than a
    ///   passphrase verdict or a 401 or 403 answer, or returns a body that
    ///   does not deserialize.
    /// - [`NetworkError::MainnetWriteForbidden`] if the endpoint reports the
    ///   mainnet passphrase, whatever `expected_passphrase` is.
    /// - [`NetworkError::EndpointNetworkMismatch`] if the endpoint reports any
    ///   other passphrase that differs from `expected_passphrase`.
    pub async fn endpoint_identity(
        &self,
        expected_passphrase: &str,
        deadline: Instant,
    ) -> Result<EndpointIdentity, WalletError> {
        let network = self
            .reported_network(&RetryPolicy::default(), deadline)
            .await?;
        self.validate_identity(&network, expected_passphrase, true, false)
    }

    /// Probes the actual chain and protocol required by a profile.
    ///
    /// Protected testnet requires a supported protocol in both builds.
    /// Mainnet requires a supported protocol and the `mainnet-write` feature.
    /// Standard testnet keeps warning-only protocol handling in both builds.
    /// This evidence grants no signing authority and retains the caller's absolute deadline.
    ///
    /// # Errors
    /// Mainnet without build support returns [`NetworkError::MainnetWriteForbidden`]
    /// before any request. Testnet receiving mainnet returns the same error.
    /// Other passphrase mismatches return [`NetworkError::EndpointNetworkMismatch`]
    /// before protocol validation. Protected profiles outside the supported range
    /// return [`NetworkError::UnsupportedProtocolVersion`]. Transport errors follow
    /// [`Self::endpoint_identity`].
    pub async fn probe_endpoint(
        &self,
        requirements: ProtectionRequirements,
        deadline: Instant,
    ) -> Result<EndpointIdentity, WalletError> {
        self.write_endpoint_under(requirements.chain(), requirements.is_protected(), deadline)
            .await
    }

    async fn write_endpoint_under(
        &self,
        chain: Caip2,
        protected: bool,
        deadline: Instant,
    ) -> Result<EndpointIdentity, WalletError> {
        if chain.is_mainnet() && !stellar_agent_core::build_info::MAINNET_WRITE {
            return Err(NetworkError::MainnetWriteForbidden.into());
        }
        let network = self
            .reported_network(&RetryPolicy::default(), deadline)
            .await?;
        self.validate_identity(
            &network,
            chain.network_passphrase(),
            !chain.is_mainnet(),
            protected,
        )
    }

    fn validate_identity(
        &self,
        network: &stellar_rpc_client::GetNetworkResponse,
        expected_passphrase: &str,
        refuse_mainnet: bool,
        protected: bool,
    ) -> Result<EndpointIdentity, WalletError> {
        if refuse_mainnet && network.passphrase == MAINNET_PASSPHRASE {
            return Err(WalletError::Network(NetworkError::MainnetWriteForbidden));
        }
        if network.passphrase != expected_passphrase {
            return Err(WalletError::Network(
                NetworkError::EndpointNetworkMismatch {
                    expected: expected_passphrase.to_owned(),
                    server: ReportedPassphrase::from_reported(&network.passphrase),
                },
            ));
        }
        self.checked_identity(network, protected)
    }

    /// Checks the endpoint's identity once for a signing path and returns a
    /// read of its latest ledger through this client.
    ///
    /// [`Self::endpoint_identity`] runs through this client under `deadline`.
    /// The returned [`PreparedSigningLedgerRead`] keeps that identity, this
    /// client, and `deadline` bound together, and each
    /// [`PreparedSigningLedgerRead::read`] asks `getLatestLedger` through the
    /// same client under the same deadline. A caller that needs both
    /// endpoints' identities before it reads either height prepares both
    /// first. Each height is the endpoint's claim: the caller compares it with
    /// an observation from another endpoint.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::endpoint_identity`].
    pub async fn prepare_signing_ledger_observation(
        &self,
        expected_passphrase: &str,
        deadline: Instant,
    ) -> Result<PreparedSigningLedgerRead<'_>, WalletError> {
        let identity = self
            .endpoint_identity(expected_passphrase, deadline)
            .await?;
        Ok(PreparedSigningLedgerRead {
            identity,
            client: self,
            deadline,
        })
    }

    /// Probes the endpoint under `requirements` once and binds a latest-ledger read.
    ///
    /// # Errors
    /// Returns the errors of [`Self::probe_endpoint`].
    pub async fn prepare_signing_ledger_observation_for_requirements(
        &self,
        requirements: ProtectionRequirements,
        deadline: Instant,
    ) -> Result<PreparedSigningLedgerRead<'_>, WalletError> {
        let identity = self.probe_endpoint(requirements, deadline).await?;
        Ok(PreparedSigningLedgerRead {
            identity,
            client: self,
            deadline,
        })
    }

    /// Returns the checked identity of the mainnet endpoint.
    ///
    /// # Errors
    /// Returns the identity probe errors, or `network.mainnet_write_forbidden`
    /// without a request when mainnet writes are disabled.
    pub async fn mainnet_endpoint(
        &self,
        deadline: Instant,
    ) -> Result<EndpointIdentity, WalletError> {
        self.write_endpoint_under(Caip2::Mainnet, true, deadline)
            .await
    }

    /// Issues the bounded `getNetwork` request of the identity probes, retried
    /// as `policy` allows, and maps a failure to the probe's refusal.
    async fn reported_network(
        &self,
        policy: &RetryPolicy,
        deadline: Instant,
    ) -> Result<stellar_rpc_client::GetNetworkResponse, WalletError> {
        #[cfg(feature = "test-hooks")]
        IDENTITY_DEADLINES.with_borrow_mut(|deadlines| deadlines.push(deadline));
        retry_with_backoff(policy, deadline, is_retryable_identity_error, || async {
            #[cfg(test)]
            self.identity_requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.get_network().await
        })
        .await
        .map_err(|e| {
            WalletError::Network(match rejected_credential_status(&e) {
                Some(status) => NetworkError::RpcCredentialRejected {
                    url: self.redacted_url(),
                    status,
                },
                None => NetworkError::EndpointIdentityUnavailable {
                    url: self.redacted_url(),
                },
            })
        })
    }

    /// Applies the protocol rule to a reported network whose passphrase the
    /// caller accepted, and builds the identity on this client.
    fn checked_identity(
        &self,
        network: &stellar_rpc_client::GetNetworkResponse,
        protected: bool,
    ) -> Result<EndpointIdentity, WalletError> {
        let chain_id = Caip2::from_passphrase(&network.passphrase);
        check_protocol_version_for_protection(chain_id, network.protocol_version, protected)
            .map_err(WalletError::Network)?;
        Ok(EndpointIdentity::checked(
            chain_id,
            network.protocol_version,
            self.redacted_url(),
            self.id,
        ))
    }

    /// Returns the RPC endpoint URL redacted to authority-only form
    /// (scheme://host\[:port\]).
    ///
    /// Used internally to populate `NetworkError::RpcUnreachable.url` without
    /// leaking credentials that may be embedded in the full URL
    /// (e.g. `https://user:token@rpc.example.com`).
    fn redacted_url(&self) -> String {
        self.url.authority()
    }
}

/// The endpoint's refusal of a sent transaction, with its decoded result.
#[derive(Debug)]
pub(crate) struct SendRefusal {
    /// `TransactionSubmissionFailed` carrying the result as text.
    pub(crate) error: stellar_rpc_client::Error,
    /// What [`leaves_sequence_unused`] says about the result.
    pub(crate) sequence_unused: bool,
}

/// Whether the refusal `result` shows the sequence number of the sent
/// transaction as free, so that the sequence floor stays where it is.
///
/// stellar-core checks a transaction in a fixed order before it admits it
/// (`TransactionFrame::commonValidPreSeqNum`, `commonValid` and
/// `checkValidWithOptionallyChargedFee`), so a code tells how far the check
/// came:
///
/// - `TxNotSupported`, `TxMalformed`, `TxMissingOperation` and
///   `TxSorobanInvalid` come before the sequence check. They reject the content
///   of the transaction, which an earlier send of the same bytes had too.
/// - `TxBadMinSeqAgeOrGap`, `TxBadAuth`, `TxInsufficientBalance`, `TxFailed`
///   and `TxBadAuthExtra` come after the sequence check passed.
///
/// Such a number can still be used later, for example once the account holds
/// enough. The floor only keeps the wallet from trusting a node that lags
/// behind, so this is harmless: the next send then gets `TxBadSeq`, which raises
/// the floor.
///
/// Every other code says nothing about the number. `TxTooEarly`, `TxTooLate`,
/// `TxInsufficientFee` and `TxNoAccount` also come before the sequence check,
/// but they depend on the moment, so an earlier send of the same bytes can have
/// used it. With `fee_bump`, only the inner result counts: a code for the fee
/// bump's own envelope says nothing about the inner transaction, whose number an
/// earlier send can have used. An inner result for a transaction that is no fee
/// bump is a contradiction and shows nothing.
pub(crate) fn leaves_sequence_unused(result: &TransactionResultResult, fee_bump: bool) -> bool {
    use stellar_xdr::TransactionResultCode as Code;
    let code = match (result, fee_bump) {
        (TransactionResultResult::TxFeeBumpInnerFailed(pair), true) => {
            pair.result.result.discriminant()
        }
        (_, true) => return false,
        (own, false) => own.discriminant(),
    };
    matches!(
        code,
        Code::TxNotSupported
            | Code::TxMalformed
            | Code::TxMissingOperation
            | Code::TxSorobanInvalid
            | Code::TxBadMinSeqAgeOrGap
            | Code::TxBadAuth
            | Code::TxInsufficientBalance
            | Code::TxFailed
            | Code::TxBadAuthExtra
    )
}

/// The transaction hash of an accepted `sendTransaction` answer, read as
/// `stellar_rpc_client::Client::send_transaction` reads it, with
/// `TRY_AGAIN_LATER` kept apart. The inner error is the refusal of an `ERROR`
/// answer that carries the result of a failure; no retry applies to it.
/// `fee_bump` says whether the sent envelope is a fee bump.
///
/// # Errors
///
/// - `MissingError` for an `ERROR` answer without a result, and
///   `InvalidResponse` when that result does not decode.
/// - `UnexpectedTransactionStatus` for an `ERROR` answer with a success result,
///   or with the inner result of a fee bump for an envelope that is none. The
///   answer contradicts itself, so it decides nothing about the transaction.
/// - `UnexpectedTransactionStatus("TRY_AGAIN_LATER")` for a
///   `TRY_AGAIN_LATER` answer: the endpoint did not take the transaction, and
///   [`is_retryable_send_error`](crate::retry::is_retryable_send_error) resends it.
/// - `Xdr` when the hash of an accepted answer does not parse.
#[allow(
    clippy::result_large_err,
    reason = "the send retry classifies this error with is_retryable_send_error, which takes the RPC client's own error type"
)]
pub(crate) fn accepted_hash(
    answer: stellar_rpc_client::SendTransactionResponse,
    fee_bump: bool,
) -> Result<Result<stellar_xdr::Hash, SendRefusal>, stellar_rpc_client::Error> {
    use std::str::FromStr as _;
    let stellar_rpc_client::SendTransactionResponse {
        hash,
        status,
        error_result_xdr,
        ..
    } = answer;
    if status == "ERROR" {
        let result = error_result_xdr
            .ok_or(stellar_rpc_client::Error::MissingError)
            .and_then(|xdr| {
                <stellar_xdr::TransactionResult as stellar_xdr::ReadXdr>::read_xdr_base64(
                    &mut stellar_xdr::Limited::new(
                        xdr.as_bytes(),
                        untrusted_decode_limits(xdr.len()),
                    ),
                )
                .map_err(|_| stellar_rpc_client::Error::InvalidResponse)
            })
            .map(|result| result.result)?;
        let foreign_inner_result =
            !fee_bump && matches!(result, TransactionResultResult::TxFeeBumpInnerFailed(_));
        if crate::submit::is_success_result(&result) || foreign_inner_result {
            return Err(stellar_rpc_client::Error::UnexpectedTransactionStatus(
                format!("{status} with the result {}", result.name()),
            ));
        }
        return Ok(Err(SendRefusal {
            sequence_unused: leaves_sequence_unused(&result, fee_bump),
            error: stellar_rpc_client::Error::TransactionSubmissionFailed(format!("{result:#?}")),
        }));
    }
    if status == crate::retry::SEND_TRY_AGAIN_LATER {
        return Err(stellar_rpc_client::Error::UnexpectedTransactionStatus(
            status,
        ));
    }
    Ok(Ok(stellar_xdr::Hash::from_str(&hash)?))
}

/// An endpoint identity checked for a signing path, bound to the client it
/// was established through and to the deadline of the signing attempt.
///
/// Constructed by [`StellarRpcClient::prepare_signing_ledger_observation`] and
/// [`StellarRpcClient::prepare_signing_ledger_observation_for_requirements`].
/// The prepared read keeps its identity, client, and deadline bound together.
/// Each read checks the client identity before requesting a height. A read
/// takes no client, identity, or deadline of its own, so every
/// [`SigningLedgerObservation`] it returns carries the identity of the
/// endpoint that reported the height, read under the original deadline.
///
/// The fields are private, so a value cannot be built outside this crate:
///
/// ```compile_fail,E0451
/// use stellar_agent_network::{EndpointIdentity, PreparedSigningLedgerRead, StellarRpcClient};
/// fn forge<'a>(
///     identity: EndpointIdentity,
///     client: &'a StellarRpcClient,
///     deadline: tokio::time::Instant,
/// ) -> PreparedSigningLedgerRead<'a> {
///     PreparedSigningLedgerRead { identity, client, deadline }
/// }
/// ```
///
/// Nor can a prepared read move to another client, identity, or deadline:
///
/// ```compile_fail,E0616
/// use stellar_agent_network::{PreparedSigningLedgerRead, StellarRpcClient};
/// fn rebind<'a>(prepared: &mut PreparedSigningLedgerRead<'a>, other: &'a StellarRpcClient) {
///     prepared.client = other;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::{EndpointIdentity, PreparedSigningLedgerRead};
/// fn relabel(prepared: &mut PreparedSigningLedgerRead<'_>, other: EndpointIdentity) {
///     prepared.identity = other;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::PreparedSigningLedgerRead;
/// fn extend(prepared: &mut PreparedSigningLedgerRead<'_>, later: tokio::time::Instant) {
///     prepared.deadline = later;
/// }
/// ```
///
/// The import and the intended calls resolve, so the snippets above fail on
/// the barrier they name and not on the path:
///
/// ```
/// use stellar_agent_core::error::WalletError;
/// use stellar_agent_network::{
///     PreparedSigningLedgerRead, SigningLedgerObservation, StellarRpcClient,
/// };
/// async fn observe_twice(
///     client: &StellarRpcClient,
///     passphrase: &str,
///     deadline: tokio::time::Instant,
/// ) -> Result<[SigningLedgerObservation; 2], WalletError> {
///     let prepared: PreparedSigningLedgerRead<'_> = client
///         .prepare_signing_ledger_observation(passphrase, deadline)
///         .await?;
///     Ok([prepared.read().await?, prepared.read().await?])
/// }
/// let _ = observe_twice;
/// ```
pub struct PreparedSigningLedgerRead<'a> {
    identity: EndpointIdentity,
    client: &'a StellarRpcClient,
    deadline: Instant,
}

impl PreparedSigningLedgerRead<'_> {
    /// Reads the endpoint's latest ledger through the bound client, under
    /// the bound deadline, and binds the height to the checked identity and
    /// the local time of the answer.
    ///
    /// The read first checks that the identity names the bound client, and
    /// requests no height when it does not. Each call sends one
    /// `getLatestLedger` request, so repeated calls observe the endpoint
    /// again without checking its identity again.
    ///
    /// # Errors
    ///
    /// [`NetworkError::RpcUnreachable`] if the identity names another client,
    /// or if the `getLatestLedger` request does not complete strictly before
    /// the deadline, fails, or returns a body that does not deserialize.
    /// [`NetworkError::RpcCredentialRejected`] if the endpoint answers HTTP 401
    /// or 403. The `url` field of both is authority-only.
    /// [`stellar_agent_core::error::WalletStateError::ClockError`] if the local
    /// arrival time cannot be read in store clock milliseconds.
    pub async fn read(&self) -> Result<SigningLedgerObservation, WalletError> {
        let client = self.client;
        if self.identity.client_id() != client.id() {
            return Err(WalletError::Network(NetworkError::RpcUnreachable {
                url: client.redacted_url(),
                reason: PREPARED_READ_CLIENT_MISMATCH.to_owned(),
            }));
        }
        let latest_ledger = client.read_latest_ledger(self.deadline).await?;
        Ok(SigningLedgerObservation::checked(
            self.identity.clone(),
            latest_ledger,
            Instant::now(),
            crate::clock::now_ms()?,
        ))
    }
}

impl std::fmt::Debug for PreparedSigningLedgerRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSigningLedgerRead")
            .field("identity", &self.identity)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// Calls to `StellarRpcClient` constructors on the calling thread
    /// (`new`, `with_credential`, and `with_test_transport`), failed ones included.
    static CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SEND_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static IDENTITY_DEADLINES: std::cell::RefCell<Vec<Instant>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Takes the identity deadlines received by clients on the calling test thread.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn take_identity_deadlines_for_test() -> Vec<Instant> {
    IDENTITY_DEADLINES.take()
}

/// Returns how many times a [`StellarRpcClient`] constructor has run on the
/// calling thread, including [`StellarRpcClient::new`],
/// [`StellarRpcClient::with_credential`], routed test-transport constructions,
/// and failed constructions.
///
/// A test reads it before and after one command or tool call on a
/// current-thread runtime. The difference is the number of clients that call
/// built, which shows whether its reads and its send shared one instance. The
/// count is per thread, so tests running in parallel do not disturb each other.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[must_use]
pub fn constructions_on_this_thread() -> usize {
    CONSTRUCTIONS.with(std::cell::Cell::get)
}

/// Counts sendTransaction attempts on the calling test thread, including retries.
/// Current-thread acceptance runtimes read the difference around one payment.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[must_use]
pub fn send_attempts_on_this_thread() -> usize {
    SEND_ATTEMPTS.with(std::cell::Cell::get)
}

/// An opt-in counter shared with an isolated acceptance child.
///
/// The counter file lives in the acceptance home, which the marker owner in
/// `stellar-agent-core` admits only inside a marked fixture directory.
#[cfg(feature = "test-hooks")]
#[allow(
    clippy::expect_used,
    reason = "an enabled acceptance observer must record every send"
)]
fn record_send_attempt_for_test() {
    SEND_ATTEMPTS.with(|count| count.set(count.get() + 1));
    if std::env::var_os("STELLAR_AGENT_TEST_COUNT_SENDS").is_some() {
        use std::io::Write as _;
        let home = stellar_agent_core::profile::schema::sandboxed_override("STELLAR_AGENT_HOME")
            .expect("the send observer requires an isolated acceptance home");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(home.join("payment-send-attempts"))
            .expect("acceptance send counter");
        writeln!(file, "send").expect("append acceptance send count");
    }
}

/// Builds the error for a transport that refuses to construct for `endpoint`.
///
/// The `url` field carries the authority form (scheme://host\[:port\]). Credentials
/// embedded in a URL, for example `https://user:token@rpc.example.com`, therefore
/// reach no log or error message. The reason goes through the same scrub as
/// every other RPC failure.
fn construction_failure(endpoint: &RpcEndpoint, e: &stellar_rpc_client::Error) -> WalletError {
    WalletError::Network(rpc_call_error(endpoint, "", e))
}

/// The reason prefix of a failed `getLedgerEntries` call.
pub(crate) const GET_LEDGER_ENTRIES_FAILED: &str = "getLedgerEntries failed: ";

/// The reason prefix of a failed `getHealth` call.
pub(crate) const GET_HEALTH_FAILED: &str = "getHealth failed: ";

/// The reason prefix of a failed `getLatestLedger` call.
const GET_LATEST_LEDGER_FAILED: &str = "getLatestLedger failed: ";

/// The reason of a `getLatestLedger` call its deadline cut off.
const LATEST_LEDGER_DEADLINE_ELAPSED: &str = "getLatestLedger exceeded its deadline";

/// The reason of a prepared read whose identity names another client.
const PREPARED_READ_CLIENT_MISMATCH: &str = "the prepared read is bound to another client";

/// The reason prefix of a failed `getTransaction` call.
const GET_TRANSACTION_FAILED: &str = "getTransaction failed: ";

/// The reason of a `getTransaction` wait whose deadline passed without an
/// answer.
const TRANSACTION_DEADLINE_ELAPSED: &str = "getTransaction exceeded its deadline";

/// The reason prefix of a failed `simulateTransaction` call.
const SIMULATE_TRANSACTION_FAILED: &str = "simulateTransaction failed: ";

/// The reason prefix of an unexpected status met while recovering a stale
/// pending receipt.
pub(crate) const STALE_PENDING_RECOVERY: &str = "stale-Pending recovery: ";

/// Builds the error for a failed call to `endpoint`.
///
/// An HTTP 401 or 403 answer is the endpoint refusing the credential, so it
/// gives [`NetworkError::RpcCredentialRejected`] with that status. Every other
/// failure gives [`NetworkError::RpcUnreachable`]. A failed `sendTransaction`
/// always gives the second: the RPC client reports it as text without the
/// status.
///
/// The `url` field holds only the endpoint's scheme, host, and port. The
/// reason is `prefix` followed by the display of `e`, scrubbed with
/// [`RpcEndpoint::scrub`]. That display carries the server's JSON-RPC error
/// `message` and raw `data`. A server or proxy can echo the credential or the
/// credential-bearing request URL there.
pub(crate) fn rpc_call_error(
    endpoint: &RpcEndpoint,
    prefix: &str,
    e: &stellar_rpc_client::Error,
) -> NetworkError {
    if let Some(status) = rejected_credential_status(e) {
        return NetworkError::RpcCredentialRejected {
            url: endpoint.authority(),
            status,
        };
    }
    NetworkError::RpcUnreachable {
        url: endpoint.authority(),
        reason: format!("{prefix}{}", endpoint.scrub_display(e)),
    }
}

/// Builds [`NetworkError::RpcUnreachable`] for a `getTransaction` answer from
/// `endpoint` whose status is none of `SUCCESS`, `FAILED`, and `NOT_FOUND`.
///
/// The status is the endpoint's own text, so it enters the reason scrubbed
/// with [`RpcEndpoint::scrub`], after `prefix`.
pub(crate) fn unexpected_status(
    endpoint: &RpcEndpoint,
    prefix: &str,
    status: &str,
) -> NetworkError {
    NetworkError::RpcUnreachable {
        url: endpoint.authority(),
        reason: format!(
            "{prefix}unexpected getTransaction status: {}",
            endpoint.scrub(status)
        ),
    }
}

/// One endpoint's `getTransaction` answer as received, with its coverage.
///
/// Built by [`StellarRpcClient::recovery_transaction`]. A field the
/// answer omits, or holds in another JSON type, is `None`. All ledgers
/// are positive 32-bit ledger numbers or `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ObservedTransaction {
    /// The status text as received.
    pub(crate) status: Option<String>,
    /// The including ledger.
    pub(crate) ledger: Option<u32>,
    /// The raw `createdAt` value: a number, a string or another JSON value.
    pub(crate) created_at: Option<serde_json::Value>,
    /// The transaction hash text as received.
    pub(crate) tx_hash: Option<String>,
    /// The envelope XDR text as received.
    pub(crate) envelope_xdr: Option<String>,
    /// The result XDR text as received.
    pub(crate) result_xdr: Option<String>,
    /// The endpoint's latest ledger.
    pub(crate) latest_ledger: Option<u32>,
    /// The endpoint's oldest retained ledger.
    pub(crate) oldest_ledger: Option<u32>,
    /// The raw close time at the latest retention boundary.
    pub(crate) latest_ledger_close_time: Option<serde_json::Value>,
    /// The raw close time at the oldest retention boundary.
    pub(crate) oldest_ledger_close_time: Option<serde_json::Value>,
}

impl ObservedTransaction {
    /// Reads the fields of a `getTransaction` result object; `None` when
    /// `answer` is not an object.
    #[must_use]
    pub(crate) fn from_json(answer: &serde_json::Value) -> Option<Self> {
        let object = answer.as_object()?;
        let text = |name: &str| {
            object
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let ledger = |name: &str| {
            object
                .get(name)
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value > 0)
        };
        Some(Self {
            status: text("status"),
            ledger: ledger("ledger"),
            created_at: object
                .get("createdAt")
                .filter(|value| !value.is_null())
                .cloned(),
            tx_hash: text("txHash"),
            envelope_xdr: text("envelopeXdr"),
            result_xdr: text("resultXdr"),
            latest_ledger: ledger("latestLedger"),
            oldest_ledger: ledger("oldestLedger"),
            latest_ledger_close_time: object.get("latestLedgerCloseTime").cloned(),
            oldest_ledger_close_time: object.get("oldestLedgerCloseTime").cloned(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RecoveryReadError {
    #[error(transparent)]
    Rpc(Box<stellar_rpc_client::Error>),
    #[error("the response has an invalid shape")]
    Shape,
    #[error(transparent)]
    Validation(#[from] WalletError),
}

impl From<stellar_rpc_client::Error> for RecoveryReadError {
    fn from(error: stellar_rpc_client::Error) -> Self {
        Self::Rpc(Box::new(error))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ObservedHealth {
    pub(crate) health: GetHealthResponse,
    pub(crate) latest_close: u64,
    oldest_close: u64,
}

impl ObservedHealth {
    fn from_json(answer: &serde_json::Value) -> Option<Self> {
        let time = |key: &str| {
            let value = answer.get(key)?;
            value.as_u64().or_else(|| value.as_str()?.parse().ok())
        };
        let observation = Self {
            health: serde_json::from_value(answer.clone()).ok()?,
            latest_close: time("latestLedgerCloseTime")?,
            oldest_close: time("oldestLedgerCloseTime")?,
        };
        let health = &observation.health;
        (health.oldest_ledger > 0
            && health.latest_ledger >= health.oldest_ledger
            && health.ledger_retention_window > 0
            && observation.oldest_close > 0
            && observation.latest_close >= observation.oldest_close)
            .then_some(observation)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;

    /// A refused send whose result declares more operation results than the
    /// text holds is an invalid answer.
    #[test]
    fn a_send_result_with_a_false_length_is_an_invalid_response() {
        use base64::Engine as _;
        // The fee, the code `txFAILED` and the operation result count.
        let mut result = 100_i64.to_be_bytes().to_vec();
        result.extend((-1_i32).to_be_bytes());
        result.extend(u32::MAX.to_be_bytes());
        let answer = stellar_rpc_client::SendTransactionResponse {
            hash: String::new(),
            status: "ERROR".to_owned(),
            error_result_xdr: Some(base64::engine::general_purpose::STANDARD.encode(result)),
            latest_ledger: 1000,
            latest_ledger_close_time: 1_699_999_999,
        };
        assert!(matches!(
            accepted_hash(answer, false),
            Err(stellar_rpc_client::Error::InvalidResponse)
        ));
    }

    /// Every result code of a refused send, with whether it shows the sequence
    /// number as unused. It counts as the result of a plain transaction and as
    /// the inner result of a fee bump, never as a fee bump's own result and never
    /// as an inner result without a fee bump.
    #[test]
    fn a_refusal_leaves_the_sequence_unused_only_for_the_listed_codes() {
        use stellar_xdr::{
            Hash, InnerTransactionResult, InnerTransactionResultExt, InnerTransactionResultPair,
            InnerTransactionResultResult as Inner, TransactionResultCode as Code,
            TransactionResultResult as Outer,
        };
        let pair = |result| InnerTransactionResultPair {
            transaction_hash: Hash([0; 32]),
            result: InnerTransactionResult {
                fee_charged: 0,
                result,
                ext: InnerTransactionResultExt::V0,
            },
        };
        macro_rules! cases {
            ($($code:ident $(($value:expr))? => $unused:literal;)*) => {
                vec![$((
                    Outer::$code $(($value))?,
                    Outer::TxFeeBumpInnerFailed(pair(Inner::$code $(($value))?)),
                    $unused,
                )),*]
            };
        }
        let cases = cases! {
            TxSuccess(vec![].try_into().unwrap()) => false;
            TxFailed(vec![].try_into().unwrap()) => true;
            TxTooEarly => false;
            TxTooLate => false;
            TxMissingOperation => true;
            TxBadSeq => false;
            TxBadAuth => true;
            TxInsufficientBalance => true;
            TxNoAccount => false;
            TxInsufficientFee => false;
            TxBadAuthExtra => true;
            TxInternalError => false;
            TxNotSupported => true;
            TxBadSponsorship => false;
            TxBadMinSeqAgeOrGap => true;
            TxMalformed => true;
            TxSorobanInvalid => true;
            TxFrozenKeyAccessed => false;
        };
        let mut covered = vec![Code::TxFeeBumpInnerSuccess, Code::TxFeeBumpInnerFailed];
        for (own, inner, unused) in cases {
            covered.push(own.discriminant());
            assert_eq!(leaves_sequence_unused(&own, false), unused, "{own:?}");
            assert_eq!(leaves_sequence_unused(&inner, true), unused, "{inner:?}");
            assert!(!leaves_sequence_unused(&own, true), "{own:?}");
            assert!(!leaves_sequence_unused(&inner, false), "{inner:?}");
        }
        assert!(!leaves_sequence_unused(
            &Outer::TxFeeBumpInnerSuccess(pair(Inner::TxSuccess(vec![].try_into().unwrap()))),
            true
        ));
        covered.sort_unstable();
        let mut every = Code::variants().to_vec();
        every.sort_unstable();
        assert_eq!(covered, every, "the table names every result code once");
    }

    #[test]
    fn protected_identity_verdict_binds_chain_protocol_and_digest() {
        use stellar_agent_core::protected::fact::{FACT_LABEL_ENDPOINT, FactDigest};
        let client = StellarRpcClient::new("https://rpc.example/path?SECRET_SENTINEL").unwrap();
        let other_client =
            StellarRpcClient::new("https://rpc.example/path?SECRET_SENTINEL").unwrap();
        assert_ne!(client.id(), other_client.id());
        let min = *crate::SUPPORTED_PROTOCOL_VERSIONS.start();
        let max = *crate::SUPPORTED_PROTOCOL_VERSIONS.end();
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            for version in [min - 1, min, max, max + 1] {
                let network: stellar_rpc_client::GetNetworkResponse =
                    serde_json::from_value(serde_json::json!({
                        "passphrase": chain.network_passphrase(), "protocolVersion": version
                    }))
                    .unwrap();
                let result = client.validate_identity(
                    &network,
                    chain.network_passphrase(),
                    !chain.is_mainnet(),
                    true,
                );
                if crate::SUPPORTED_PROTOCOL_VERSIONS.contains(&version) {
                    let identity = result.unwrap();
                    assert_eq!(identity.chain_id(), Some(chain));
                    assert_eq!(identity.client_id(), client.id());
                    assert_eq!(identity.authority(), "https://rpc.example");
                    assert_eq!(identity.protocol_version(), version);
                    let mut digest = FactDigest::new(FACT_LABEL_ENDPOINT);
                    digest
                        .present(true)
                        .bytes(chain.caip2_str().as_bytes())
                        .u32(version)
                        .bytes(b"https://rpc.example")
                        .u64(client.id());
                    assert_eq!(identity.fact_digest(), digest.finish());
                } else {
                    assert!(matches!(
                        result,
                        Err(WalletError::Network(NetworkError::UnsupportedProtocolVersion {
                            protocol_version,
                            supported_min,
                            supported_max,
                        })) if protocol_version == version
                            && supported_min == min
                            && supported_max == max
                    ));
                }
            }
        }
    }

    #[test]
    fn identity_passphrase_refusals_precede_protocol() {
        for protected in [false, true] {
            let client = StellarRpcClient::new("https://rpc.example").unwrap();
            for (reported, expected, refuse_mainnet, code) in [
                (
                    MAINNET_PASSPHRASE,
                    Caip2::Testnet.network_passphrase(),
                    true,
                    "network.mainnet_write_forbidden",
                ),
                (
                    "UNKNOWN_SENTINEL",
                    Caip2::Testnet.network_passphrase(),
                    true,
                    "network.endpoint_network_mismatch",
                ),
                (
                    Caip2::Testnet.network_passphrase(),
                    MAINNET_PASSPHRASE,
                    false,
                    "network.endpoint_network_mismatch",
                ),
            ] {
                let network = serde_json::from_value(
                    serde_json::json!({"passphrase": reported, "protocolVersion": 31}),
                )
                .unwrap();
                let error = client
                    .validate_identity(&network, expected, refuse_mainnet, protected)
                    .unwrap_err();
                assert_eq!(error.code(), code);
                assert!(!format!("{error:?} {error}").contains("UNKNOWN_SENTINEL"));
            }
        }
    }

    #[tokio::test]
    async fn requirements_probe_keeps_mainnet_build_refusal_local() {
        use stellar_agent_core::profile::ProtectionSetting;
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};

        let requirements = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();
        for entry in 0..2 {
            let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
            let deadline = Instant::now() - std::time::Duration::from_secs(1);
            let result = match entry {
                0 => client
                    .probe_endpoint(requirements, deadline)
                    .await
                    .map(|_| ()),
                _ => client.mainnet_endpoint(deadline).await.map(|_| ()),
            };
            let error = result.unwrap_err();
            let attempts = client
                .identity_requests
                .load(std::sync::atomic::Ordering::Relaxed);
            if stellar_agent_core::build_info::MAINNET_WRITE {
                assert_eq!(error.code(), "network.endpoint_identity_unavailable");
                assert_eq!(attempts, 1);
            } else {
                assert_eq!(error.code(), "network.mainnet_write_forbidden");
                assert_eq!(attempts, 0);
            }
        }

        let min = *crate::SUPPORTED_PROTOCOL_VERSIONS.start();
        let max = *crate::SUPPORTED_PROTOCOL_VERSIONS.end();
        for (passphrase, version, valid) in [
            (MAINNET_PASSPHRASE, min, true),
            (MAINNET_PASSPHRASE, max, true),
            (TESTNET_PASSPHRASE, min, false),
            (TESTNET_PASSPHRASE, max, false),
        ] {
            for entry in 0..2 {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                        serde_json::json!({
                            "passphrase": passphrase,
                            "protocolVersion": version,
                        }),
                    ))
                    .mount(&server)
                    .await;
                let client = StellarRpcClient::new(&server.uri()).unwrap();
                let deadline = Instant::now() + std::time::Duration::from_secs(5);
                let result = match entry {
                    0 => client.probe_endpoint(requirements, deadline).await,
                    _ => client.mainnet_endpoint(deadline).await,
                };
                let attempts = client
                    .identity_requests
                    .load(std::sync::atomic::Ordering::Relaxed);
                let requests = server.received_requests().await.unwrap().len();
                let cell = format!("passphrase={passphrase}, version={version}, entry={entry}");
                if !stellar_agent_core::build_info::MAINNET_WRITE {
                    assert_eq!(
                        result.unwrap_err().code(),
                        "network.mainnet_write_forbidden",
                        "{cell}"
                    );
                    assert_eq!(attempts, 0, "{cell}");
                    assert_eq!(requests, 0, "{cell}");
                } else if valid {
                    let identity = result.expect(&cell);
                    assert_eq!(identity.chain_id(), Some(Caip2::Mainnet), "{cell}");
                    assert_eq!(identity.protocol_version(), version, "{cell}");
                    assert_eq!(attempts, 1, "{cell}");
                    assert_eq!(requests, 1, "{cell}");
                } else {
                    assert_eq!(
                        result.unwrap_err().code(),
                        "network.endpoint_network_mismatch",
                        "{cell}"
                    );
                    assert_eq!(attempts, 1, "{cell}");
                    assert_eq!(requests, 1, "{cell}");
                }
            }
        }

        let protected_testnet = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "passphrase": TESTNET_PASSPHRASE,
                    "protocolVersion": max + 1,
                }),
            ))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let error = client
            .probe_endpoint(
                protected_testnet,
                Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.unsupported_protocol_version");
        assert_eq!(
            client
                .identity_requests
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    async fn bounded_identity_entries_observe_deadline_once() {
        use stellar_agent_core::profile::ProtectionSetting;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for entry in 0..5 {
            let mainnet_entry = entry >= 3;
            let passphrase = if mainnet_entry {
                MAINNET_PASSPHRASE
            } else {
                Caip2::Testnet.network_passphrase()
            };
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": passphrase,
                        "protocolVersion": 30,
                    }),
                ))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            take_identity_deadlines_for_test();
            let result = match entry {
                0 => client
                    .endpoint_identity(Caip2::Testnet.network_passphrase(), deadline)
                    .await
                    .map(|_| ()),
                1 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(
                            Caip2::Testnet,
                            Some(ProtectionSetting::Standard),
                        )
                        .unwrap(),
                        deadline,
                    )
                    .await
                    .map(|_| ()),
                2 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(
                            Caip2::Testnet,
                            Some(ProtectionSetting::MainnetEquivalent),
                        )
                        .unwrap(),
                        deadline,
                    )
                    .await
                    .map(|_| ()),
                3 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
                        deadline,
                    )
                    .await
                    .map(|_| ()),
                _ => client.mainnet_endpoint(deadline).await.map(|_| ()),
            };
            let attempts = client
                .identity_requests
                .load(std::sync::atomic::Ordering::Relaxed);
            if mainnet_entry && !stellar_agent_core::build_info::MAINNET_WRITE {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.mainnet_write_forbidden"
                );
                assert!(take_identity_deadlines_for_test().is_empty());
                assert_eq!(attempts, 0);
                assert_eq!(server.received_requests().await.unwrap().len(), 0);
            } else {
                result.unwrap();
                assert_eq!(take_identity_deadlines_for_test(), vec![deadline]);
                assert_eq!(attempts, 2);
                assert_eq!(server.received_requests().await.unwrap().len(), 2);
            }

            let failing = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&failing)
                .await;
            let client = StellarRpcClient::new(&failing.uri()).unwrap();
            let expired = Instant::now() - std::time::Duration::from_secs(1);
            take_identity_deadlines_for_test();
            let result = match entry {
                0 => client
                    .endpoint_identity(Caip2::Testnet.network_passphrase(), expired)
                    .await
                    .map(|_| ()),
                1 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(
                            Caip2::Testnet,
                            Some(ProtectionSetting::Standard),
                        )
                        .unwrap(),
                        expired,
                    )
                    .await
                    .map(|_| ()),
                2 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(
                            Caip2::Testnet,
                            Some(ProtectionSetting::MainnetEquivalent),
                        )
                        .unwrap(),
                        expired,
                    )
                    .await
                    .map(|_| ()),
                3 => client
                    .probe_endpoint(
                        ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
                        expired,
                    )
                    .await
                    .map(|_| ()),
                _ => client.mainnet_endpoint(expired).await.map(|_| ()),
            };
            let attempts = client
                .identity_requests
                .load(std::sync::atomic::Ordering::Relaxed);
            if mainnet_entry && !stellar_agent_core::build_info::MAINNET_WRITE {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.mainnet_write_forbidden"
                );
                assert!(take_identity_deadlines_for_test().is_empty());
                assert_eq!(attempts, 0);
                assert_eq!(failing.received_requests().await.unwrap().len(), 0);
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.endpoint_identity_unavailable"
                );
                assert_eq!(take_identity_deadlines_for_test(), vec![expired]);
                assert_eq!(attempts, 1);
            }
        }
    }

    #[tokio::test]
    async fn oracle_read_probe_attempts_request_in_both_builds() {
        let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let error = crate::ReadOracle::verify(
            &client,
            crate::endpoint_identity::MAINNET_REQUIREMENTS,
            Instant::now() - std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "network.witness_unavailable");
        assert_eq!(
            client
                .identity_requests
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn recovery_identity_keeps_transport_failures_distinct_from_validation() {
        let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let result = crate::ReadOracle::verify_once(
            &client,
            crate::endpoint_identity::MAINNET_REQUIREMENTS,
            Instant::now() + std::time::Duration::from_secs(1),
        )
        .await;
        assert!(matches!(result, Err(RecoveryReadError::Rpc(_))));
    }
    use crate::redact::rpc_error_fixtures::{
        ECHOED_URL, ENDPOINT, ENDPOINT_AUTHORITY, ERROR_OBJECTS, assert_scrubbed, call_error,
    };

    /// The enabled send observer counts in a marked home and panics with its
    /// message in an unmarked one, which then holds no counter file.
    #[cfg(feature = "test-hooks")]
    #[test]
    #[serial_test::serial]
    fn send_observer_counts_in_a_marked_home_and_panics_in_an_unmarked_one() {
        use stellar_agent_test_support::env_guard::ScopedEnvVar;
        let _enabled = ScopedEnvVar::new("STELLAR_AGENT_TEST_COUNT_SENDS", Some("1".as_ref()));
        let home = tempfile::tempdir().unwrap();
        let counter = home.path().join("payment-send-attempts");
        let _home = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(home.path().as_os_str()));
        let payload = std::panic::catch_unwind(record_send_attempt_for_test)
            .expect_err("an unmarked home panics");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());
        assert_eq!(
            message,
            Some("the send observer requires an isolated acceptance home"),
            "unmarked home panic message"
        );
        assert!(!counter.exists(), "unmarked home holds no counter");
        stellar_agent_test_support::sandbox::mark_sandbox(home.path()).unwrap();
        record_send_attempt_for_test();
        assert_eq!(
            std::fs::read_to_string(&counter).unwrap(),
            "send\n",
            "marked home counts the send"
        );
    }

    #[tokio::test]
    async fn wallet_simulate_retries_busy() {
        use stellar_baselib::{
            account::{Account, AccountBehavior},
            transaction::TransactionBehavior,
            transaction_builder::{TransactionBuilder, TransactionBuilderBehavior},
        };
        for busy in [2, 4] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "latestLedger": 123, "minResourceFee": "100",
                        "results": [{"auth": [], "xdr": "AAAAAQ=="}]
                    }),
                ))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(|request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().unwrap();
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0", "id": body["id"],
                        "error": {"code": -32004, "message": "preflight queue full"}
                    }))
                })
                .with_priority(1)
                .up_to_n_times(busy)
                .mount(&server)
                .await;
            let source = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
            let mut account = Account::new(&source, "0").unwrap();
            let envelope =
                TransactionBuilder::new(&mut account, "Test SDF Network ; September 2015", None)
                    .fee(100_u32)
                    .add_operation(stellar_xdr::Operation {
                        source_account: None,
                        body: stellar_xdr::OperationBody::Inflation,
                    })
                    .build_for_simulation()
                    .to_envelope()
                    .unwrap();
            let result = StellarRpcClient::new(&server.uri())
                .unwrap()
                .simulate_transaction_envelope(&envelope)
                .await;
            if busy == 2 {
                assert_eq!(result.unwrap().latest_ledger, 123);
            } else {
                assert!(
                    matches!(result, Err(NetworkError::RpcUnreachable { ref reason, .. }) if reason.starts_with("simulateTransaction failed: ")),
                    "{result:?}"
                );
            }
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                if busy == 2 { 3 } else { 4 }
            );
        }
    }

    /// Coverage ledgers survive only as positive 32-bit numbers: missing and
    /// invalid values stay absent, equal values both survive, and the raw
    /// time and texts are kept as received. One request per read.
    #[tokio::test]
    async fn transaction_coverage_missing_invalid_and_equal() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        let cases = [
            (serde_json::json!({}), None, None),
            (
                serde_json::json!({"latestLedger": 500, "oldestLedger": 500}),
                Some(500),
                Some(500),
            ),
            (
                serde_json::json!({"latestLedger": "500", "oldestLedger": -1}),
                None,
                None,
            ),
            (
                serde_json::json!({"latestLedger": 0, "oldestLedger": 4_294_967_296_u64}),
                None,
                None,
            ),
            (
                serde_json::json!({"latestLedger": 7.5, "oldestLedger": null}),
                None,
                None,
            ),
            (
                serde_json::json!({"latestLedger": 900, "oldestLedger": 10}),
                Some(900),
                Some(10),
            ),
        ];
        let hash = stellar_xdr::Hash([7; 32]);
        for (coverage, latest, oldest) in cases {
            let mut body = serde_json::json!({
                "status": "NOT_FOUND",
                "createdAt": "-5",
                "txHash": "AB07",
            });
            for (name, value) in coverage.as_object().unwrap() {
                body[name] = value.clone();
            }
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(body))
                .expect(1)
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let observed = client.recovery_transaction(&hash).await.unwrap();
            assert_eq!(observed.latest_ledger, latest, "{coverage}");
            assert_eq!(observed.oldest_ledger, oldest, "{coverage}");
            assert_eq!(observed.status.as_deref(), Some("NOT_FOUND"));
            assert_eq!(observed.created_at, Some(serde_json::json!("-5")));
            assert_eq!(observed.tx_hash.as_deref(), Some("AB07"));
            assert_eq!(observed.ledger, None);
            server.verify().await;
        }
        assert_eq!(
            ObservedTransaction::from_json(&serde_json::json!([1])),
            None
        );
        let zero_ledger = ObservedTransaction::from_json(&serde_json::json!({
            "ledger": 0,
            "latestLedger": 0,
        }))
        .unwrap();
        assert_eq!(zero_ledger.ledger, None);
        assert_eq!(zero_ledger.latest_ledger, None);
    }

    #[test]
    fn inclusion_ledgers_survive_only_as_positive_u32() {
        for (body, expected) in [
            (serde_json::json!({}), None),
            (serde_json::json!({"ledger": null}), None),
            (serde_json::json!({"ledger": 0}), None),
            (serde_json::json!({"ledger": -1}), None),
            (serde_json::json!({"ledger": 1.5}), None),
            (serde_json::json!({"ledger": "1"}), None),
            (serde_json::json!({"ledger": 4_294_967_296_u64}), None),
            (serde_json::json!({"ledger": 1}), Some(1)),
            (serde_json::json!({"ledger": 120}), Some(120)),
            (serde_json::json!({"ledger": u32::MAX}), Some(u32::MAX)),
        ] {
            assert_eq!(
                ObservedTransaction::from_json(&body).unwrap().ledger,
                expected,
                "{body}"
            );
        }
    }

    fn unreachable_parts(err: NetworkError) -> (String, String) {
        match err {
            NetworkError::RpcUnreachable { url, reason } => (url, reason),
            other => panic!("expected RpcUnreachable, got {other:?}"),
        }
    }

    /// Every prefix the client's call sites pass keeps its place, and the
    /// server text after it keeps only the echoed host and port.
    #[test]
    fn rpc_call_error_scrubs_the_server_text_after_each_prefix() {
        let prefixes = [
            "",
            GET_LEDGER_ENTRIES_FAILED,
            GET_HEALTH_FAILED,
            GET_LATEST_LEDGER_FAILED,
            GET_TRANSACTION_FAILED,
            SIMULATE_TRANSACTION_FAILED,
        ];
        for prefix in prefixes {
            for (case, raw) in ERROR_OBJECTS {
                let (url, reason) = unreachable_parts(rpc_call_error(
                    &RpcEndpoint::plain(ENDPOINT),
                    prefix,
                    &call_error(raw),
                ));
                assert_eq!(
                    url, ENDPOINT_AUTHORITY,
                    "{case}: the endpoint keeps its authority"
                );
                assert!(
                    reason.starts_with(prefix),
                    "{case}: the prefix stays: {reason}"
                );
                assert!(
                    reason.contains("ErrorObject"),
                    "{case}: the reason still names the error object: {reason}"
                );
                assert_scrubbed(case, &reason);
            }
        }
    }

    /// A construction failure whose error text holds a URL keeps only that
    /// URL's host and port in the reason, and the endpoint keeps only its
    /// authority. The error is synthetic: the mapping is the same for every
    /// error the transport returns.
    #[test]
    fn construction_failure_scrubs_its_reason() {
        let e = stellar_rpc_client::Error::InvalidUrl(format!("refused {ECHOED_URL}"));
        let WalletError::Network(err) = construction_failure(&RpcEndpoint::plain(ENDPOINT), &e)
        else {
            panic!("a construction failure is a network error");
        };
        let (url, reason) = unreachable_parts(err);
        assert_eq!(url, ENDPOINT_AUTHORITY);
        assert_scrubbed("construction", &reason);
    }

    /// Every call to the constructor counts on the calling thread, a refused
    /// URL included, and on no other thread.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn every_construction_counts_on_the_calling_thread_only() {
        let before = constructions_on_this_thread();
        let _built = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let _refused = StellarRpcClient::new("https://archive example.com/rpc");
        assert_eq!(constructions_on_this_thread() - before, 2);

        let elsewhere = std::thread::spawn(|| {
            let before = constructions_on_this_thread();
            let _built = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
            constructions_on_this_thread() - before
        })
        .join()
        .unwrap();
        assert_eq!(elsewhere, 1);
        assert_eq!(
            constructions_on_this_thread() - before,
            2,
            "another thread's construction does not count here"
        );
    }

    /// A URL the transport refuses to parse fails construction with the
    /// stable code, and the credentials it carried reach neither field.
    #[test]
    fn new_with_an_unparseable_credentialed_url_reports_rpc_unreachable() {
        let err = StellarRpcClient::new("https://user:SECRET@archive example.com/rpc?token=SECRET")
            .err()
            .expect("a URL with a space in its host must not construct");
        assert_eq!(err.code(), "network.rpc_unreachable");
        let rendered = err.to_string();
        for leaked in ["SECRET", "token=", "user:"] {
            assert!(
                !rendered.contains(leaked),
                "{leaked} reached the error: {rendered}"
            );
        }
    }

    /// A value with a space, `+`, `/`, and `%`, so that its query and path
    /// forms differ from the raw one.
    const VALUE: &str = "k3y +/%2F v4lue";

    fn header() -> RpcCredentialPlacement {
        RpcCredentialPlacement::Header {
            name: "X-API-Key".to_owned(),
        }
    }

    fn query() -> RpcCredentialPlacement {
        RpcCredentialPlacement::Query {
            name: "apikey".to_owned(),
        }
    }

    fn secret(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    fn credentialed(url: &str, placement: &RpcCredentialPlacement) -> StellarRpcClient {
        StellarRpcClient::with_credential(url, placement, Zeroizing::new(VALUE.to_owned())).unwrap()
    }

    /// `url()` and every authority the client reports are the configured
    /// URL's, for each placement; the credential reaches only the transport
    /// target of a query or path placement.
    #[test]
    fn with_credential_keeps_url_credential_free() {
        for url in [
            "https://rpc.example.com/v1/",
            "http://127.0.0.1:9",
            "https://h",
        ] {
            for placement in [header(), query(), RpcCredentialPlacement::Path {}] {
                let client = credentialed(url, &placement);
                assert_eq!(client.url(), url);
                assert_eq!(client.url.authority(), redact_url_authority(url));
                let target = client.inner.base_url();
                match placement {
                    RpcCredentialPlacement::Header { .. } => {
                        assert!(!target.contains("k3y"), "{target}");
                    }
                    RpcCredentialPlacement::Query { .. } => {
                        assert!(
                            target.ends_with("?apikey=k3y+%2B%2F%252F+v4lue"),
                            "{target}"
                        );
                    }
                    _ => assert!(target.contains("/k3y%20+%2F%252F%20v4lue"), "{target}"),
                }
            }
        }
    }

    /// A URL with a username or a password refuses before anything is built.
    #[test]
    fn with_credential_refuses_a_userinfo_url() {
        for url in [
            "https://user:pass@rpc.example.com",
            "https://user@rpc.example.com/rpc",
            "https://:pass@rpc.example.com",
        ] {
            for placement in [header(), query(), RpcCredentialPlacement::Path {}] {
                let err = StellarRpcClient::with_credential(
                    url,
                    &placement,
                    Zeroizing::new(VALUE.to_owned()),
                )
                .err()
                .unwrap();
                assert!(
                    matches!(
                        err,
                        WalletError::Network(NetworkError::RpcCredentialUnusable {
                            reason: RpcCredentialDefect::Userinfo
                        })
                    ),
                    "{url}: {err:?}"
                );
                assert_eq!(err.code(), "network.rpc_credential_refused");
            }
        }
    }

    /// The value and the placement are checked again at construction.
    #[test]
    fn with_credential_refuses_a_bad_value_or_placement() {
        for (value, defect) in [
            (String::new(), RpcCredentialDefect::Empty),
            (
                "a".repeat(stellar_agent_core::profile::schema::MAX_RPC_CREDENTIAL_BYTES + 1),
                RpcCredentialDefect::TooLong,
            ),
            ("a\nb".to_owned(), RpcCredentialDefect::ControlCharacter),
        ] {
            let err = StellarRpcClient::with_credential(
                "https://rpc.example.com",
                &header(),
                Zeroizing::new(value),
            )
            .err()
            .unwrap();
            assert!(
                matches!(
                    err,
                    WalletError::Network(NetworkError::RpcCredentialUnusable { reason })
                        if reason == defect
                ),
                "{err:?}"
            );
        }
        for value in [".", ".."] {
            let build = |placement| {
                StellarRpcClient::with_credential(
                    "https://rpc.example.com",
                    &placement,
                    Zeroizing::new(value.to_owned()),
                )
            };
            assert!(
                matches!(
                    build(RpcCredentialPlacement::Path {}),
                    Err(WalletError::Network(NetworkError::RpcCredentialUnusable {
                        reason: RpcCredentialDefect::DotSegment
                    }))
                ),
                "{value}"
            );
            assert!(build(header()).is_ok(), "{value}: a header sends dots");
        }
        for placement in [
            RpcCredentialPlacement::Header {
                name: "Host".to_owned(),
            },
            RpcCredentialPlacement::Header {
                name: "X Key".to_owned(),
            },
            RpcCredentialPlacement::Query {
                name: "a&b".to_owned(),
            },
            RpcCredentialPlacement::Query {
                name: String::new(),
            },
        ] {
            let err = StellarRpcClient::with_credential(
                "https://rpc.example.com",
                &placement,
                Zeroizing::new(VALUE.to_owned()),
            )
            .err()
            .unwrap();
            assert!(
                matches!(
                    err,
                    WalletError::Network(NetworkError::RpcCredentialUnusable {
                        reason: RpcCredentialDefect::Placement
                    })
                ),
                "{placement:?}: {err:?}"
            );
        }
    }

    /// A URL that does not parse refuses with the stable transport code and
    /// carries neither the credential nor the URL's secret parts.
    #[test]
    fn with_credential_reports_an_unparseable_url_without_its_parts() {
        let err = StellarRpcClient::with_credential(
            "https://archive example.com/rpc?token=SECRET",
            &header(),
            Zeroizing::new(VALUE.to_owned()),
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "network.rpc_unreachable");
        let rendered = format!("{err} {err:?}");
        for leaked in ["SECRET", "token=", "k3y"] {
            assert!(!rendered.contains(leaked), "{leaked}: {rendered}");
        }
    }

    /// Each credential form, placed bare in a server text and inside an
    /// echoed URL, is gone from every error the mapping helpers build, and
    /// the URL scrub still runs after it.
    #[test]
    fn credential_value_is_scrubbed_from_every_mapped_error() {
        let query_form = "k3y+%2B%2F%252F+v4lue";
        let path_form = "k3y%20+%2F%252F%20v4lue";
        for (placement, wire) in [
            (header(), VALUE),
            (query(), query_form),
            (RpcCredentialPlacement::Path {}, path_form),
        ] {
            let endpoint = RpcEndpoint::credentialed(ENDPOINT, secret(VALUE), &placement);
            let text = format!(
                "bad key {VALUE} sent as {wire} via \
                 https://user:SECRET@archive.example.com:8443/rpc/{wire}"
            );
            let raw = serde_json::json!({"code": -32000, "message": text}).to_string();
            for prefix in ["", GET_LEDGER_ENTRIES_FAILED, SIMULATE_TRANSACTION_FAILED] {
                let (url, reason) =
                    unreachable_parts(rpc_call_error(&endpoint, prefix, &call_error(&raw)));
                assert_eq!(url, ENDPOINT_AUTHORITY);
                assert!(
                    reason.contains("bad key [redacted] sent as [redacted] via"),
                    "{reason}"
                );
                assert_scrubbed(&format!("{placement:?}"), &reason);
                for form in [VALUE, query_form, path_form, "k3y"] {
                    assert!(!reason.contains(form), "{form}: {reason}");
                }
            }
            let (_, reason) = unreachable_parts(unexpected_status(&endpoint, "", &text));
            assert!(!reason.contains("k3y"), "{reason}");
            assert_eq!(
                endpoint.redact_credential(&format!("simulation refused {wire}")),
                "simulation refused [redacted]"
            );
        }
    }

    /// A construction failure whose text holds the credential loses it.
    #[test]
    fn construction_failure_scrubs_the_credential() {
        for placement in [header(), query(), RpcCredentialPlacement::Path {}] {
            let endpoint = RpcEndpoint::credentialed(ENDPOINT, secret(VALUE), &placement);
            let e =
                stellar_rpc_client::Error::InvalidUrl(format!("refused {VALUE} at {ECHOED_URL}"));
            let WalletError::Network(err) = construction_failure(&endpoint, &e) else {
                panic!("a construction failure is a network error");
            };
            let (url, reason) = unreachable_parts(err);
            assert_eq!(url, ENDPOINT_AUTHORITY);
            assert!(!reason.contains("k3y"), "{reason}");
            assert_scrubbed("construction", &reason);
        }
    }

    /// The token after a header value's scheme is scrubbed on its own from
    /// eight bytes on; a shorter one stays, the full value never does.
    #[test]
    fn header_scheme_token_is_scrubbed_from_eight_bytes() {
        for (value, token, scrubbed) in [
            ("Bearer abcdefg", "abcdefg", false),
            ("Bearer abcdefgh", "abcdefgh", true),
            ("Api-Key 0123456789abcdef", "0123456789abcdef", true),
        ] {
            let endpoint = RpcEndpoint::credentialed(ENDPOINT, secret(value), &header());
            let echoed = endpoint.redact_credential(&format!("token {token}; full {value}"));
            assert!(echoed.ends_with("full [redacted]"), "{echoed}");
            assert_eq!(
                echoed.starts_with("token [redacted]"),
                scrubbed,
                "{value}: {echoed}"
            );
        }
        let query_endpoint =
            RpcEndpoint::credentialed(ENDPOINT, secret("Bearer abcdefgh"), &query());
        assert_eq!(
            query_endpoint.redact_credential("token abcdefgh"),
            "token abcdefgh"
        );
    }

    /// A status the endpoint invented enters the reason scrubbed, after the
    /// prefix and the fixed wording.
    #[test]
    fn unexpected_status_scrubs_the_status_text() {
        for prefix in ["", STALE_PENDING_RECOVERY] {
            let (url, reason) = unreachable_parts(unexpected_status(
                &RpcEndpoint::plain(ENDPOINT),
                prefix,
                &format!("PENDING {ECHOED_URL}"),
            ));
            assert_eq!(url, ENDPOINT_AUTHORITY);
            assert_eq!(
                reason,
                format!(
                    "{prefix}unexpected getTransaction status: \
                     \"PENDING archive.example.com:8443\""
                )
            );
        }
    }

    /// The scrub replaces the credential first, then keeps the echoed URL's
    /// host and port, escapes control characters, `"` and `\`, and quotes the
    /// result.
    #[test]
    fn scrub_replaces_the_credential_then_quotes() {
        for placement in [header(), query(), RpcCredentialPlacement::Path {}] {
            let endpoint = RpcEndpoint::credentialed(ENDPOINT, secret(VALUE), &placement);
            let text =
                format!("bad key {VALUE}\u{1b}[2J at {ECHOED_URL} said \"no\" C:\\x\r\nnext");
            assert_eq!(
                endpoint.scrub(&text),
                "\"bad key [redacted]\\u{001b}[2J at archive.example.com:8443 said \\\"no\\\" \
                 C:\\\\x next\"",
                "{placement:?}"
            );
        }
    }

    /// A URL the server echoed into an error keeps host and port, and the
    /// scrubbed display holds at most the bound between its quotes, followed
    /// by the cut marker.
    #[test]
    fn scrub_display_scrubs_a_url_before_the_cut() {
        let text = format!(
            "upstream https://user:SECRET@archive.example.com:8443/rpc?token=SECRET refused {}",
            "x".repeat(300)
        );
        let e = stellar_rpc_client::Error::TransactionSubmissionFailed(text);
        assert!(
            e.to_string().chars().count() > crate::redact::MAX_SERVER_TEXT_CHARS,
            "the fixture must exceed the bound"
        );

        let out = RpcEndpoint::plain("https://rpc.example.com").scrub_display(&e);

        let body = out
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix("\"..."))
            .unwrap_or_else(|| panic!("a cut display is quoted and ends with ...: {out}"));
        assert_eq!(
            body.chars().count(),
            crate::redact::MAX_SERVER_TEXT_CHARS,
            "the body holds the bound: {out}"
        );
        assert!(
            body.starts_with(
                "transaction submission failed: upstream archive.example.com:8443 refused x"
            ),
            "the URL keeps host and port: {out}"
        );
        for leaked in ["SECRET", "token=", "user:", "https://"] {
            assert!(
                !out.contains(leaked),
                "{leaked} reached the log text: {out}"
            );
        }
    }

    /// The scrubbed display removes the credential forms of its endpoint
    /// before the cut, a value placed bare in the text included.
    #[test]
    fn scrub_display_scrubs_the_credential_before_the_cut() {
        let endpoint =
            RpcEndpoint::credentialed("https://rpc.example.com", secret("k3y+/%25 v"), &query());
        let text = format!("echo k3y+/%25 v and k3y%2B%2F%2525+v {}", "x".repeat(300));
        let out = endpoint.scrub_display(&stellar_rpc_client::Error::TransactionSubmissionFailed(
            text,
        ));
        assert!(!out.contains("k3y"), "{out}");
        assert!(
            out.starts_with("\"transaction submission failed: echo [redacted] and [redacted] x"),
            "{out}"
        );
        assert!(out.ends_with("\"..."), "{out}");
    }

    /// A prepared read whose identity names another client sends no request
    /// and refuses with the binding reason under the endpoint's authority. The
    /// same client bound to its own identity reads.
    #[tokio::test]
    async fn prepared_read_refuses_a_mismatched_client() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 29}),
            ))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&format!("{}/rpc?token=SECRET", server.uri())).unwrap();
        let other = StellarRpcClient::new(&server.uri()).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let identity_of = |client_id| {
            EndpointIdentity::checked(Some(Caip2::Testnet), 29, client.redacted_url(), client_id)
        };

        let mismatched = PreparedSigningLedgerRead {
            identity: identity_of(other.id()),
            client: &client,
            deadline,
        };
        match mismatched.read().await {
            Err(WalletError::Network(NetworkError::RpcUnreachable { url, reason })) => {
                assert_eq!(url, server.uri());
                assert_eq!(reason, PREPARED_READ_CLIENT_MISMATCH);
            }
            other => panic!("a mismatched binding must refuse: {other:?}"),
        }
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no height is requested"
        );

        let bound = PreparedSigningLedgerRead {
            identity: identity_of(client.id()),
            client: &client,
            deadline,
        };
        assert_eq!(bound.read().await.unwrap().ledger(), 1000);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    struct GatedRpcResponder {
        result: serde_json::Value,
        arrived: std::sync::Arc<std::sync::atomic::AtomicBool>,
        release: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }

    impl wiremock::Respond for GatedRpcResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            self.arrived
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let rx = self.release.lock().unwrap().take();
            if let Some(rx) = rx {
                let _ = rx.recv();
            }
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": self.result,
            }))
        }
    }

    /// Under a paused Tokio clock, an answer that arrives at `Instant::now() == deadline`
    /// refuses even when the RPC answer succeeded; an answer arriving just before the
    /// deadline succeeds, and an already-ended deadline sends no request.
    #[tokio::test(start_paused = true)]
    async fn prepared_signing_ledger_read_refuses_answer_at_deadline() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use std::time::Duration;
        use stellar_agent_test_support::timing::{ClockHold, let_io_run, wait_until};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};

        for at_deadline in [true, false] {
            let _hold = ClockHold::new();
            let arrived = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(GatedRpcResponder {
                    result: serde_json::json!({
                        "id": "ab".repeat(32),
                        "sequence": 1000,
                        "protocolVersion": 29,
                    }),
                    arrived: Arc::clone(&arrived),
                    release: Arc::new(Mutex::new(Some(rx))),
                })
                .mount(&server)
                .await;

            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let start = Instant::now();
            let span = Duration::from_secs(2);
            let deadline = start + span;
            let identity = EndpointIdentity::checked(
                Some(Caip2::Testnet),
                29,
                client.redacted_url(),
                client.id(),
            );
            let prepared = PreparedSigningLedgerRead {
                identity,
                client: &client,
                deadline,
            };

            let mut read = std::pin::pin!(prepared.read());
            tokio::select! {
                biased;
                res = &mut read => panic!("gated read completed before release: {res:?}"),
                () = wait_until("getLatestLedger arrived", || arrived.load(Ordering::SeqCst)) => {}
            }
            assert_eq!(Instant::now(), start);

            tx.send(()).unwrap();
            let_io_run(Duration::from_millis(50)).await;
            assert_eq!(Instant::now(), start);

            let step = if at_deadline {
                span
            } else {
                span - Duration::from_millis(1)
            };
            tokio::time::advance(step).await;
            if at_deadline {
                assert_eq!(Instant::now(), deadline);
            } else {
                assert!(Instant::now() < deadline);
            }

            let result = read.await;
            if at_deadline {
                match result {
                    Err(WalletError::Network(NetworkError::RpcUnreachable { url, reason })) => {
                        assert_eq!(url, server.uri());
                        assert_eq!(reason, LATEST_LEDGER_DEADLINE_ELAPSED);
                    }
                    other => panic!("answer arriving at exact deadline must refuse: {other:?}"),
                }
            } else {
                assert_eq!(result.unwrap().ledger(), 1000);
            }
        }

        // Already-ended deadline sends no request.
        let _hold = ClockHold::new();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 29}),
            ))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let expired = PreparedSigningLedgerRead {
            identity: EndpointIdentity::checked(
                Some(Caip2::Testnet),
                29,
                client.redacted_url(),
                client.id(),
            ),
            client: &client,
            deadline: Instant::now(),
        };
        match expired.read().await {
            Err(WalletError::Network(NetworkError::RpcUnreachable { url, reason })) => {
                assert_eq!(url, server.uri());
                assert_eq!(reason, LATEST_LEDGER_DEADLINE_ELAPSED);
            }
            other => panic!("expired prepared read must refuse: {other:?}"),
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// Under a paused Tokio clock, `latest_ledger_within` refuses an already-ended
    /// deadline without sending a request, refuses an answer arriving exactly at
    /// `deadline` with `network.endpoint_not_ready`, accepts an answer arriving
    /// just before `deadline`, and maps an in-budget RPC error to
    /// `network.endpoint_not_ready` with credential scrubbing.
    #[tokio::test(start_paused = true)]
    async fn latest_ledger_within_refuses_at_deadline() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use std::time::Duration;
        use stellar_agent_test_support::timing::{ClockHold, let_io_run, wait_until};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};

        for at_deadline in [true, false] {
            let _hold = ClockHold::new();
            let arrived = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(GatedRpcResponder {
                    result: serde_json::json!({
                        "id": "ab".repeat(32),
                        "sequence": 4321,
                        "protocolVersion": 29,
                    }),
                    arrived: Arc::clone(&arrived),
                    release: Arc::new(Mutex::new(Some(rx))),
                })
                .mount(&server)
                .await;

            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let start = Instant::now();
            let span = Duration::from_secs(2);
            let deadline = start + span;

            let mut read = std::pin::pin!(client.latest_ledger_within(deadline));
            tokio::select! {
                biased;
                res = &mut read => panic!("gated latest_ledger_within finished early: {res:?}"),
                () = wait_until("latest_ledger_within arrived", || arrived.load(Ordering::SeqCst)) => {}
            }
            assert_eq!(Instant::now(), start);

            tx.send(()).unwrap();
            let_io_run(Duration::from_millis(50)).await;
            assert_eq!(Instant::now(), start);

            let step = if at_deadline {
                span
            } else {
                span - Duration::from_millis(1)
            };
            tokio::time::advance(step).await;
            let result = read.await;
            if at_deadline {
                let err = result.unwrap_err();
                assert_eq!(err.code(), "network.endpoint_not_ready", "{err:?}");
            } else {
                assert_eq!(result.unwrap(), 4321);
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        // Already-ended deadline sends no request.
        let _hold = ClockHold::new();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"id": "ab".repeat(32), "sequence": 4321, "protocolVersion": 29}),
            ))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let err = client
            .latest_ledger_within(Instant::now())
            .await
            .unwrap_err();
        assert_eq!(err.code(), "network.endpoint_not_ready", "{err:?}");
        assert!(server.received_requests().await.unwrap().is_empty());

        // In-budget RPC error maps to EndpointNotReady and scrubs credentials.
        let err_server = MockServer::start().await;
        let authority = err_server.address().to_string();
        let url = format!("http://agent:SECRET-TOKEN@{authority}/rpc");
        Mock::given(method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": { "code": -32603, "message": format!("upstream {url} failed") }
                })),
            )
            .mount(&err_server)
            .await;
        let cred_client = StellarRpcClient::new(&url).unwrap();
        let err = cred_client
            .latest_ledger_within(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "network.endpoint_not_ready", "{err:?}");
        assert!(!err.to_string().contains("SECRET-TOKEN"), "{err}");
    }

    /// A `getTransaction` answer with `status`.
    fn transaction_answer(status: &str) -> stellar_agent_test_support::EchoIdResponder {
        stellar_agent_test_support::EchoIdResponder::new(serde_json::json!({"status": status}))
    }

    /// After `NOT_FOUND` and after a retryable error the wait asks again, and
    /// the first answer that knows the transaction ends it.
    #[tokio::test]
    async fn await_transaction_asks_again_until_the_endpoint_knows_it() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for behind in [true, false] {
            let server = MockServer::start().await;
            let first = Mock::given(method("POST"));
            let first = if behind {
                first.respond_with(transaction_answer("NOT_FOUND"))
            } else {
                first.respond_with(ResponseTemplate::new(503))
            };
            first.with_priority(1).up_to_n_times(1).mount(&server).await;
            Mock::given(method("POST"))
                .respond_with(transaction_answer("FAILED"))
                .mount(&server)
                .await;
            let record = StellarRpcClient::new(&server.uri())
                .unwrap()
                .await_transaction(
                    &stellar_xdr::Hash([7; 32]),
                    Instant::now() + std::time::Duration::from_secs(60),
                )
                .await
                .unwrap();
            assert_eq!(record.status(), "FAILED");
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }
    }

    /// An endpoint that never knows the transaction, or refuses every request,
    /// is asked until the deadline, and its last answer returns then.
    #[tokio::test(start_paused = true)]
    async fn await_transaction_returns_the_last_answer_at_the_deadline() {
        use crate::submit::confirmation_trace;
        use std::time::Duration;
        use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until, wake_at};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let _hold = ClockHold::new();
        for refused in [false, true] {
            let server = MockServer::start().await;
            let answer = Mock::given(method("POST"));
            if refused {
                answer.respond_with(ResponseTemplate::new(401))
            } else {
                answer.respond_with(transaction_answer("NOT_FOUND"))
            }
            .mount(&server)
            .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let start = Instant::now();
            let deadline = start + Duration::from_millis(1_900);
            confirmation_trace::reset();
            let answer = drive_call(
                client.await_transaction(&stellar_xdr::Hash([7; 32]), deadline),
                |probe| async move {
                    // The client reports no event for an HTTP 401 answer. The
                    // pause starts in the task poll that reads the answer.
                    for (pauses, until) in [(1, start + RECHECK_INTERVAL), (2, deadline)] {
                        wait_until("the pause after an answer", || {
                            probe.finished()
                                || confirmation_trace::snapshot().sleeps.len() == pauses
                        })
                        .await;
                        if !probe.finished() {
                            wake_at(&probe, until, "the end of the pause", || {}).await;
                        }
                    }
                },
            )
            .await;
            assert_eq!(Instant::now(), deadline);
            if refused {
                assert!(
                    matches!(
                        answer,
                        Err(NetworkError::RpcCredentialRejected { status: 401, .. })
                    ),
                    "{answer:?}"
                );
            } else {
                assert_eq!(answer.unwrap().status(), "NOT_FOUND");
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }
    }

    /// A first answer that hangs is cut at the deadline, which the reason
    /// names.
    #[tokio::test]
    async fn await_transaction_cuts_a_hanging_answer_at_the_deadline() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let started = Instant::now();
        let answer = StellarRpcClient::new(&server.uri())
            .unwrap()
            .await_transaction(
                &stellar_xdr::Hash([7; 32]),
                started + std::time::Duration::from_millis(200),
            )
            .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
        assert!(
            matches!(
                &answer,
                Err(NetworkError::RpcUnreachable { url, reason })
                    if *url == server.uri() && reason == TRANSACTION_DEADLINE_ELAPSED
            ),
            "{answer:?}"
        );
    }

    /// Every read reports an HTTP 401 or 403 answer as a refused credential
    /// after one request.
    #[tokio::test]
    async fn every_read_reports_a_refused_credential() {
        use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        const ACCOUNT: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let signed =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::for_source_with_sequence(
                [7; 32], 1,
            );
        let envelope =
            TransactionEnvelope::from_xdr_base64(signed.envelope_xdr(), Limits::none()).unwrap();
        for status in [401_u16, 403] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let network = WalletError::Network;
            let reads = [
                client.get_ledger_entries(&[]).await.err().map(network),
                client.get_health().await.err().map(network),
                client
                    .get_health_within(Instant::now() + std::time::Duration::from_secs(30))
                    .await
                    .err()
                    .map(network),
                client.get_fee_stats().await.err().map(network),
                client
                    .read_latest_ledger(Instant::now() + std::time::Duration::from_secs(30))
                    .await
                    .err()
                    .map(network),
                client
                    .simulate_transaction_envelope(&envelope)
                    .await
                    .err()
                    .map(network),
                client
                    .get_transaction_raw(&stellar_xdr::Hash([1; 32]))
                    .await
                    .err()
                    .map(network),
                client.get_transaction_status(&"ab".repeat(32)).await.err(),
                crate::fetch_account(&client, ACCOUNT, &[]).await.err(),
                crate::fetch_data_entry(&client, ACCOUNT, "name")
                    .await
                    .err(),
            ];
            let count = reads.len();
            for (index, error) in reads.into_iter().enumerate() {
                let error = error.expect("a refused request fails the read");
                assert!(
                    matches!(
                        &error,
                        WalletError::Network(NetworkError::RpcCredentialRejected { url, status: got })
                            if *url == server.uri() && *got == status
                    ),
                    "read {index}: {error:?}"
                );
                assert_eq!(error.code(), "network.rpc_credential_refused");
            }
            assert_eq!(server.received_requests().await.unwrap().len(), count);

            // The same ledger read as a readiness read is an endpoint that is
            // not ready.
            let error = client
                .latest_ledger_within(Instant::now() + std::time::Duration::from_secs(30))
                .await
                .unwrap_err();
            assert_eq!(error.code(), "network.endpoint_not_ready");
            assert!(
                error
                    .to_string()
                    .contains(&format!("getLatestLedger failed: HTTP {status}")),
                "{error}"
            );
        }
    }

    /// A hash that is not 64 hexadecimal characters refuses before a request,
    /// and the error does not repeat it.
    #[tokio::test]
    async fn a_malformed_transaction_hash_is_a_config_error() {
        let server = wiremock::MockServer::start().await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        for hash in ["abc123".to_owned(), "zz".repeat(32)] {
            let error = client.get_transaction_status(&hash).await.unwrap_err();
            assert_eq!(error.code(), "validation.config_invalid");
            let text = error.to_string();
            assert!(text.contains("tx_hash"), "{text}");
            assert!(text.contains("not 64 hexadecimal characters"), "{text}");
            assert!(!text.contains(&hash), "{text}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_fee_stats_classifies_http_401_and_403_as_credential_rejected() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for status in [
            http::StatusCode::UNAUTHORIZED.as_u16(),
            http::StatusCode::FORBIDDEN.as_u16(),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let client =
                StellarRpcClient::new(&format!("{}/rpc?token=SECRET", server.uri())).unwrap();
            let err = client.get_fee_stats().await.unwrap_err();
            assert!(
                matches!(
                    &err,
                    NetworkError::RpcCredentialRejected { url, status: actual }
                        if url == &server.uri() && *actual == status
                ),
                "HTTP {status} must map to RpcCredentialRejected with authority URL, got {err:?}"
            );
            assert_eq!(
                WalletError::Network(err).code(),
                "network.rpc_credential_refused"
            );
            server.verify().await;
        }
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let err = client.get_fee_stats().await.unwrap_err();
        assert!(
            matches!(err, NetworkError::RpcUnreachable { .. }),
            "HTTP 500 must stay RpcUnreachable, got {err:?}"
        );
        server.verify().await;
    }
}
