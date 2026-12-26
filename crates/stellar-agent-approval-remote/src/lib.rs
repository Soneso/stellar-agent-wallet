//! TLS-protected, passkey-authenticated remote approval HTTP surface.
//!
//! Every approval and rejection requires a fresh assertion bound to the entry.
//! Standard testnet trusts the live profile allowlist and enrolled operator keys.
//! Protected profiles require an origin and leaf SPKI pin from the verified policy.
//! Signed login and consent trust policy credentials alone; the store supplies counters.
//! Each verified login or decision checks the counter once under the store lock.
//! Receipt verification and commit do not update counters.
//!
//! Preparation and startup admit current profile scope before TLS and binding.
//! Signed file loading requires explicit PEM paths; startup checks the actual served leaf pin.
//! Every listener admits one HTTPS origin: `Host` must name it, and a write must carry it as `Origin`.
//! A signed listener takes that origin from the policy, independent of backend ports.
//! The secure session cookie and page CSRF header protect consent routes and assets.
//! Fresh consent after a policy re-sign requires restart; listeners never reload TLS.
//!
//! Persistent serving requires exposure consent at the CLI.
//! One-shot serving prints a secret-free signed link and scopes routes to one entry.
//! Standard-testnet enrollment writes remain local; its remote helper only displays registration data.
//! Signed consent mounts no enrollment helper; [`enroll_listener`] serves signed-origin enrollment.

#![deny(unsafe_code)]

mod challenge_store;
pub mod config_validate;
pub mod enroll_listener;
mod rate_limit;
pub mod session;
pub mod tls;
mod verify;
mod wire;

mod routes;
mod templates;
mod web;

// Gated on the feature alone, not `any(test, feature = "test-helpers")`: the
// module needs the optional `p256` dependency, which is gated to the same
// feature (`test-helpers = ["dep:p256"]`), so `cfg(test)` alone would compile
// its `use p256::...` imports without the dependency. Every internal consumer
// (`signed_origin_test_leaf` and test code in `routes.rs`,
// `enroll_listener.rs`, `tls.rs` and this file) is gated on the feature too.
#[cfg(feature = "test-helpers")]
pub mod test_helpers;

/// Generates an independent P-256 leaf and its SPKI pin for listener clients.
///
/// # Panics
///
/// Panics if certificate generation fails for the supplied DNS host.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn signed_origin_test_leaf(host: &str) -> test_helpers::PinnedLeaf {
    test_helpers::pinned_leaf(host, &rcgen::PKCS_ECDSA_P256_SHA256)
}

pub use config_validate::{RemoteConfigValidationError, validate_remote_config};
pub use stellar_agent_loopback_http::brand::PageIdentity;
pub use tls::{ProvisionedTls, TlsProvisionError, provision_or_load};

use std::net::SocketAddr;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use stellar_agent_loopback_http::security_headers::SecurityHeadersLayer;
use stellar_agent_loopback_http::signed_origin::{SignedHostLayer, SignedOriginLayer};

/// [`axum_server::Handle`] specialized to a plain socket-address listener.
type ServerHandle = axum_server::Handle<SocketAddr>;
use stellar_agent_approval_ui::DecisionContext;
use stellar_agent_approval_ui::presence::{
    PresenceCompletion, PresenceConfig, SignedOriginMode, signed_origin_consent,
};
use stellar_agent_core::approval::ListenerIdentity;
use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::operator_credentials::OperatorApprovalCredentialStore;
use stellar_agent_core::approval::{
    ApprovalContext, CurrentPresencePolicy, PresenceApprovalAuthority, RemoteApprovalAuthority,
    RemoteApprovalAuthorization,
};
use stellar_agent_core::policy::v1::approval_origin::HTTPS_DEFAULT_PORT;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::{ApprovalFailure, WalletError};
use tokio::task::JoinHandle;

use challenge_store::{ActionChallengeStore, LoginChallengeStore};
use rate_limit::TokenBucket;
use session::SessionState;

/// Maximum request body size accepted by the server: the loopback
/// approval-inbox server's cap; assertion payloads are well under it.
pub use stellar_agent_approval_ui::BODY_LIMIT_BYTES;

/// Deadline for a listener's graceful shutdown to finish its connections.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Time a listener's shutdown waits for the server task beyond
/// [`SHUTDOWN_DEADLINE`] before it reports the task as stuck.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Signals the server to stop when it goes out of scope.
struct ShutdownGuard(ServerHandle);

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// The running TLS server of one listener.
///
/// Dropping it, also through the cancellation of the task that owns it, stops
/// the server at once and releases its socket.
pub(crate) struct ListenerServer {
    /// What the errors and the log call this listener.
    name: &'static str,
    guard: ShutdownGuard,
    task: JoinHandle<()>,
}

impl ListenerServer {
    /// Serves `router` over TLS on the bound, nonblocking `listener`.
    pub(crate) fn spawn(
        name: &'static str,
        listener: std::net::TcpListener,
        tls: RustlsConfig,
        router: Router,
    ) -> Self {
        let handle = ServerHandle::new();
        let guard = ShutdownGuard(handle.clone());
        let task = tokio::spawn(async move {
            let result = match axum_server::tls_rustls::from_tcp_rustls(listener, tls) {
                Ok(server) => {
                    server
                        .handle(handle)
                        .serve(router.into_make_service())
                        .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::error!(error = %error, "{name} task exited with error");
            }
        });
        Self { name, guard, task }
    }

    /// Stops the server gracefully and waits for its task.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic string when the task does not stop within the
    /// deadline or ends in a panic.
    pub(crate) async fn shutdown(self) -> Result<(), String> {
        let name = self.name;
        self.guard.0.graceful_shutdown(Some(SHUTDOWN_DEADLINE));
        tokio::time::timeout(SHUTDOWN_DEADLINE + SHUTDOWN_GRACE, self.task)
            .await
            .map_err(|_| format!("{name} did not stop within the shutdown deadline"))?
            .map_err(|error| format!("{name} task panicked: {error}"))
    }

    /// Observes the server task; completion means its listener was dropped.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn abort_handle(&self) -> tokio::task::AbortHandle {
        self.task.abort_handle()
    }

    /// A trigger that stops the server at once, as a failed server does.
    #[cfg(feature = "test-helpers")]
    pub(crate) fn stop_trigger(&self) -> impl Fn() + Send + Sync + 'static {
        let server = self.guard.0.clone();
        move || server.shutdown()
    }
}

/// Configuration for [`start_remote_serve`].
#[non_exhaustive]
pub struct RemoteServeConfig {
    /// Backend address, validated at preparation and startup independently of the public origin.
    pub bind_addr: SocketAddr,
    /// WebAuthn Relying Party ID: a lowercase DNS hostname whose last label is
    /// not a number, never an IP literal.
    pub rp_id: String,
    /// Where the current stored profile lives. Standard consent uses its
    /// allowlist and enrollment; signed consent uses the canonical counter store.
    pub authority: RemoteApprovalAuthority,
    /// The decision context (store path, keyring ref, audit writer, profile),
    /// reused verbatim from `stellar-agent-approval-ui`, so this crate
    /// never re-implements attestation, grant persistence, or audit
    /// plumbing.
    pub decision_context: DecisionContext,
    /// Provisioned TLS certificate and key (see [`provision_or_load`]).
    pub tls: ProvisionedTls,
    /// The identity the served pages announce.
    ///
    /// [`PageIdentity::neutral`] unless
    /// [`RemoteServeConfig::with_page_identity`] supplies one: a deployment
    /// that configured nothing serves pages with a plain title, no name, and
    /// no mark.
    page_identity: PageIdentity,
    one_shot: Option<PresenceConfig>,
}

impl RemoteServeConfig {
    /// Constructs a `RemoteServeConfig`.
    ///
    /// `#[non_exhaustive]` blocks external struct-literal construction.
    /// `stellar-agent-cli` builds its configuration with
    /// [`RemoteServeConfig::from_profile`].
    #[must_use]
    pub fn new(
        bind_addr: SocketAddr,
        rp_id: impl Into<String>,
        authority: RemoteApprovalAuthority,
        decision_context: DecisionContext,
        tls: ProvisionedTls,
    ) -> Self {
        Self {
            bind_addr,
            rp_id: rp_id.into(),
            authority,
            decision_context,
            tls,
            page_identity: PageIdentity::neutral(),
            one_shot: None,
        }
    }

    /// Admits the stored profile before loading TLS. Startup rereads current authority
    /// and validates the actual public TLS bytes again.
    ///
    /// # Errors
    /// Returns policy, configuration, permission, or pin refusals before binding.
    pub async fn from_profile(
        bind_addr: SocketAddr,
        remote: &stellar_agent_core::profile::schema::RemoteApprovalConfig,
        authority: RemoteApprovalAuthority,
        decision_context: DecisionContext,
    ) -> Result<Self, RemoteServeStartError> {
        let (loaded, signed) = admit_profile(
            Some((bind_addr, &remote.rp_id)),
            &authority,
            &decision_context.context,
            decision_context.presence_authority.as_ref(),
        )?;
        validate_config(&remote.bind, &remote.rp_id)?;
        let current_profile = signed
            .as_ref()
            .map_or_else(|| loaded.profile(), |(current, _, _)| current.profile());
        if current_profile.remote_approval.as_ref() != Some(remote) {
            return Err(policy_unavailable().into());
        }
        let pin = signed
            .as_ref()
            .map(|(_, _, listener)| listener.identity.cert_spki_sha256());
        let (tls, _) =
            tls::select_tls(&decision_context.context.profile_name, remote, pin.as_ref()).await?;
        Ok(Self::new(
            bind_addr,
            &remote.rp_id,
            authority,
            decision_context,
            tls,
        ))
    }

    /// Sets the identity the served pages announce.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_page_identity(mut self, page_identity: PageIdentity) -> Self {
        self.page_identity = page_identity;
        self
    }

    /// Restricts this listener to one entry and returns presence to its command.
    #[must_use]
    pub fn with_one_shot(mut self, config: PresenceConfig) -> Self {
        self.one_shot = Some(config);
        self
    }
}

/// The identity of a signed-origin listener and the protected authority whose
/// policy admits it.
#[derive(Clone)]
pub(crate) struct SignedListener {
    pub(crate) identity: ListenerIdentity,
    pub(crate) authority: PresenceApprovalAuthority,
}

/// Shared axum state for all handlers.
#[derive(Clone)]
pub(crate) struct RemoteServeState {
    pub(crate) listener: Option<SignedListener>,
    pub(crate) selected_nonce: Option<std::sync::Arc<str>>,
    pub(crate) rp_id: std::sync::Arc<str>,
    /// The exact `https://<rp_id>[:<port>]` origin every WebAuthn
    /// assertion's `clientDataJSON.origin` must match, and the one the `Host`
    /// and `Origin` checks admit. A signed listener takes it from the policy
    /// and the standard-testnet listener from [`expected_https_origin`], at
    /// server-start time, never per-request.
    pub(crate) expected_origin: std::sync::Arc<str>,
    /// The served profile's authorization source, read at every check.
    pub(crate) authority: std::sync::Arc<RemoteApprovalAuthority>,
    /// The chain the served profile is on; a profile whose current chain
    /// differs is no authorization.
    pub(crate) chain: Caip2,
    pub(crate) ctx: std::sync::Arc<RemoteContext>,
    pub(crate) operator_credentials: std::sync::Arc<OperatorApprovalCredentialStore>,
    pub(crate) login_challenges: std::sync::Arc<StdMutex<LoginChallengeStore>>,
    pub(crate) action_challenges: std::sync::Arc<StdMutex<ActionChallengeStore>>,
    pub(crate) login_rate_limiter: std::sync::Arc<StdMutex<TokenBucket>>,
    /// Single live session: remote approval is single-operator-sufficient,
    /// and a fresh login replaces any prior session.
    pub(crate) session: std::sync::Arc<StdMutex<Option<SessionState>>>,
    /// The identity every served page renders, neutral unless the deployment
    /// configured one.
    pub(crate) identity: std::sync::Arc<PageIdentity>,
}

pub(crate) struct RemoteContext {
    pub(crate) context: stellar_agent_core::approval::ApprovalContext,
    pub(crate) store_path: std::path::PathBuf,
    pub(crate) presence_authority: Option<stellar_agent_core::approval::PresenceApprovalAuthority>,
    pub(crate) decision: Option<std::sync::Arc<DecisionContext>>,
}

impl From<DecisionContext> for RemoteContext {
    fn from(context: DecisionContext) -> Self {
        Self {
            context: context.context.clone(),
            store_path: context.store_path.clone(),
            presence_authority: context.presence_authority.clone(),
            decision: Some(std::sync::Arc::new(context)),
        }
    }
}

struct ListenerConfig {
    bind_addr: SocketAddr,
    rp_id: String,
    authority: RemoteApprovalAuthority,
    decision_context: RemoteContext,
    tls: ProvisionedTls,
    page_identity: PageIdentity,
    one_shot: Option<PresenceConfig>,
}

/// Handle to a running remote-approval server.
///
/// Dropping the handle, also through the cancellation of the task that owns
/// it, stops the server at once and releases its socket.
pub struct RemoteServeHandle {
    local_addr: SocketAddr,
    server: ListenerServer,
    public_origin: String,
    completion: Option<PresenceCompletion>,
    #[cfg(feature = "test-helpers")]
    test_session: std::sync::Arc<StdMutex<Option<SessionState>>>,
}

impl std::fmt::Debug for RemoteServeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteServeHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl RemoteServeHandle {
    /// Observes the listener task; completion means its listener was dropped.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> [tokio::task::AbortHandle; 1] {
        [self.server.abort_handle()]
    }

    /// Exposes session timing and CSRF state to adversarial listener tests.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn session_for_test(&self) -> std::sync::Arc<StdMutex<Option<SessionState>>> {
        self.test_session.clone()
    }

    /// The public origin of this listener.
    #[must_use]
    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// Takes the completion channel of a one-shot ceremony once.
    pub fn take_completion(&mut self) -> Option<PresenceCompletion> {
        self.completion.take()
    }

    /// The actual bound socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Triggers graceful shutdown, awaiting the server task.
    ///
    /// # Errors
    ///
    /// Returns an error string if the server task does not stop within the
    /// shutdown deadline or panicked.
    pub async fn shutdown(self) -> Result<(), String> {
        self.server.shutdown().await
    }
}

/// Errors starting the remote-approval server.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RemoteServeStartError {
    /// A verified-policy or configuration refusal before binding.
    #[error("{0}")]
    Policy(#[from] WalletError),
    /// A TLS file or served-leaf pin refusal before binding.
    #[error("{0}")]
    Tls(#[from] TlsProvisionError),
    /// Protected remote consent requires a signed approval origin.
    #[error("{}", ApprovalFailure::PresenceRemoteUnsupported)]
    PresenceUnsupported,
    /// The listener could not be bound (port in use, permission, etc.).
    #[error("remote-approval listener bind failed: {kind:?}")]
    Bind {
        /// The I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// The decision context names a chain that is not a Stellar CAIP-2 ID.
    #[error("remote-approval decision context names an unknown chain: {detail}")]
    UnknownChain {
        /// Non-secret diagnostic detail.
        detail: String,
    },
}

impl RemoteServeStartError {
    /// Converts startup errors to their CLI envelope codes.
    #[must_use]
    pub fn into_wallet_error(self) -> WalletError {
        match self {
            Self::Policy(error) => error,
            Self::Tls(error) => error.wallet_error(),
            Self::PresenceUnsupported => {
                WalletError::Approval(ApprovalFailure::PresenceRemoteUnsupported)
            }
            error => {
                WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                    detail: format!("approve.remote_serve_start_failed: {error}"),
                })
            }
        }
    }
}

fn policy_unavailable() -> WalletError {
    WalletError::Approval(ApprovalFailure::PresencePolicyUnavailable)
}

fn validate_config(bind: &str, rp_id: &str) -> Result<SocketAddr, WalletError> {
    validate_remote_config(bind, rp_id).map_err(|error| {
        WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
            detail: format!("approve.remote_config_invalid: {error}"),
        })
    })
}

fn check_context(
    context: &ApprovalContext,
    authority: &RemoteApprovalAuthority,
    loaded: &RemoteApprovalAuthorization,
) -> Result<(), WalletError> {
    context.check_binding()?;
    let stored = ApprovalContext::from_profile(authority.profile_name(), loaded.profile());
    if context.profile_name != stored.profile_name
        || context.requirements() != stored.requirements()
        || context.endpoint_host != stored.endpoint_host
        || context.signer_account != stored.signer_account
    {
        return Err(policy_unavailable());
    }
    Ok(())
}

type SignedProfile = (
    CurrentPresencePolicy,
    stellar_agent_core::policy::v1::approval_origin::ApprovalOrigin,
    SignedListener,
);

fn check_protected_authority(
    authority: &RemoteApprovalAuthority,
    protected: &PresenceApprovalAuthority,
) -> Result<(), WalletError> {
    if protected.profile_name() != authority.profile_name()
        || authority.credentials_path()
            != stellar_agent_core::approval::operator_credentials::default_operator_approval_credentials_path(authority.profile_name())
                .map_err(|_| policy_unavailable())?
    {
        return Err(policy_unavailable());
    }
    Ok(())
}

fn check_one_shot_scope(
    one: &PresenceConfig,
    authority: &RemoteApprovalAuthority,
    store_path: &std::path::Path,
) -> Result<(), WalletError> {
    if one.authority.profile_name() != authority.profile_name() || one.store_path != store_path {
        return Err(policy_unavailable());
    }
    Ok(())
}

fn admit_profile(
    requested: Option<(SocketAddr, &str)>,
    authority: &RemoteApprovalAuthority,
    context: &ApprovalContext,
    protected: Option<&PresenceApprovalAuthority>,
) -> Result<(RemoteApprovalAuthorization, Option<SignedProfile>), RemoteServeStartError> {
    if context.chain_id == stellar_agent_core::approval::presence::MAINNET_CHAIN_ID
        && protected.is_none()
    {
        return Err(RemoteServeStartError::PresenceUnsupported);
    }
    context
        .chain_id
        .parse::<Caip2>()
        .map_err(|error| RemoteServeStartError::UnknownChain {
            detail: error.to_string(),
        })?;
    if let Some((bind, rp_id)) = requested {
        validate_config(&bind.to_string(), rp_id)?;
    }
    if authority.profile_dir()
        != stellar_agent_core::profile::schema::default_profile_dir()
            .map_err(|_| policy_unavailable())?
    {
        return Err(policy_unavailable().into());
    }
    let loaded = authority.load_current()?;
    check_context(context, authority, &loaded)?;
    let remote = loaded.remote_config();
    validate_config(&remote.bind, &remote.rp_id)?;
    let rp_id = requested.map_or(remote.rp_id.as_str(), |(_, rp_id)| rp_id);
    let current = if loaded.requirements().is_protected() {
        let protected = protected.ok_or_else(policy_unavailable)?;
        check_protected_authority(authority, protected)?;
        let current = protected.load_current()?;
        context.check_policy(&current)?;
        if loaded.profile() != current.profile() {
            return Err(policy_unavailable().into());
        }
        let origin = current
            .policy()
            .protections()
            .and_then(|body| body.approval_origin.clone())
            .ok_or(RemoteServeStartError::PresenceUnsupported)?;
        let identity = ListenerIdentity::capture(current.policy())?;
        if remote.rp_id != origin.rp_id() || rp_id != origin.rp_id() {
            return Err(WalletError::Approval(ApprovalFailure::OriginProfileMismatch).into());
        }
        let listener = SignedListener {
            identity,
            authority: protected.clone(),
        };
        Some((current, origin, listener))
    } else {
        if protected.is_some() || remote.rp_id != rp_id {
            return Err(policy_unavailable().into());
        }
        None
    };
    Ok((loaded, current))
}

/// Checks live authority without advancing a pin or requiring the captured policy digest.
pub(crate) fn current_listener_matches(
    state: &RemoteServeState,
    current: &CurrentPresencePolicy,
) -> bool {
    let Some(listener) = &state.listener else {
        return false;
    };
    let Ok(loaded) = state.authority.load_current() else {
        return false;
    };
    // The loaded snapshot already requires enabled remote approval. Full profile
    // equality below also binds the policy snapshot to that configuration.
    state.ctx.context.check_policy(current).is_ok()
        && check_context(&state.ctx.context, &state.authority, &loaded).is_ok()
        && loaded.chain() == state.chain
        && loaded.profile() == current.profile()
        && loaded.rp_id() == state.rp_id.as_ref()
        && current.policy().protections().is_some_and(|body| {
            body.approval_origin.as_ref().is_some_and(|origin| {
                origin.as_str() == state.expected_origin.as_ref()
                    && origin.rp_id() == state.rp_id.as_ref()
            }) && body.approval_cert_spki_sha256 == Some(listener.identity.cert_spki_sha256())
        })
}

#[cfg(any(test, feature = "test-helpers"))]
static BIND_ATTEMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Number of attempts at the consent listener's actual socket boundary.
/// Tests comparing this counter must serialize listener startups.
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn consent_bind_attempts() -> usize {
    BIND_ATTEMPTS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Starts the remote-approval HTTPS server.
///
/// # Errors
///
/// See [`RemoteServeStartError`] variants.
pub async fn start_remote_serve(
    config: RemoteServeConfig,
) -> Result<RemoteServeHandle, RemoteServeStartError> {
    start_listener(ListenerConfig {
        bind_addr: config.bind_addr,
        rp_id: config.rp_id,
        authority: config.authority,
        decision_context: config.decision_context.into(),
        tls: config.tls,
        page_identity: config.page_identity,
        one_shot: config.one_shot,
    })
    .await
}

/// Starts the signed-origin TLS ceremony for one command without holding its audit writer.
///
/// # Errors
/// Returns policy, disabled-remote, TLS, bind, or presented-entry refusals.
pub async fn start_remote_presence(
    config: PresenceConfig,
) -> Result<RemoteServeHandle, RemoteServeStartError> {
    let (config, loaded, current) = prepare_remote_presence(config).await?;
    start_admitted_listener(config, loaded, current).await
}

async fn prepare_remote_presence(
    config: PresenceConfig,
) -> Result<
    (
        ListenerConfig,
        RemoteApprovalAuthorization,
        Option<SignedProfile>,
    ),
    RemoteServeStartError,
> {
    let authority = RemoteApprovalAuthority::for_profile(&config.context.profile_name)?;
    let (loaded, current) =
        admit_profile(None, &authority, &config.context, Some(&config.authority))?;
    let remote = loaded.remote_config();
    let bind_addr = validate_config(&remote.bind, &remote.rp_id)?;
    let pin = current
        .as_ref()
        .map(|(_, _, listener)| listener.identity.cert_spki_sha256());
    let (tls, _) = tls::select_tls(&config.context.profile_name, remote, pin.as_ref()).await?;
    let context = RemoteContext {
        context: config.context.clone(),
        store_path: config.store_path.clone(),
        presence_authority: Some(config.authority.clone()),
        decision: None,
    };
    Ok((
        ListenerConfig {
            bind_addr,
            rp_id: remote.rp_id.clone(),
            authority,
            decision_context: context,
            tls,
            page_identity: config.page_identity.clone(),
            one_shot: Some(config),
        },
        loaded,
        current,
    ))
}

async fn start_listener(
    config: ListenerConfig,
) -> Result<RemoteServeHandle, RemoteServeStartError> {
    let (loaded, signed) = admit_profile(
        Some((config.bind_addr, &config.rp_id)),
        &config.authority,
        &config.decision_context.context,
        config.decision_context.presence_authority.as_ref(),
    )?;
    start_admitted_listener(config, loaded, signed).await
}

/// Retains admission snapshots for TLS validation and listener configuration.
async fn start_admitted_listener(
    config: ListenerConfig,
    loaded: RemoteApprovalAuthorization,
    signed: Option<SignedProfile>,
) -> Result<RemoteServeHandle, RemoteServeStartError> {
    if let Some(one) = &config.one_shot {
        let (current, _, _) = signed
            .as_ref()
            .ok_or(RemoteServeStartError::PresenceUnsupported)?;
        check_context(&one.context, &config.authority, &loaded)?;
        check_one_shot_scope(one, &config.authority, &config.decision_context.store_path)?;
        one.context.check_policy(current)?;
    }
    if let Some((_, _, listener)) = &signed {
        tls::verify_pin(&config.tls, &listener.identity.cert_spki_sha256())?;
    }
    // Public PEM fields may have changed since preparation.
    let rustls_config = tls::server_config(&config.tls)?;

    let chain = loaded.chain();
    let operator_credentials =
        OperatorApprovalCredentialStore::new(config.authority.credentials_path().to_path_buf());

    // The unsigned listener sets its origin once the socket is bound.
    let expected_origin: std::sync::Arc<str> = signed
        .as_ref()
        .map_or("", |(_, origin, _)| origin.as_str())
        .into();
    let mut state = RemoteServeState {
        listener: signed.as_ref().map(|(_, _, listener)| listener.clone()),
        selected_nonce: config
            .one_shot
            .as_ref()
            .map(|one| one.entry.approval_nonce.clone().into()),
        rp_id: config.rp_id.clone().into(),
        expected_origin,
        authority: std::sync::Arc::new(config.authority),
        chain,
        ctx: std::sync::Arc::new(config.decision_context),
        operator_credentials: std::sync::Arc::new(operator_credentials),
        login_challenges: std::sync::Arc::new(StdMutex::new(LoginChallengeStore::new())),
        action_challenges: std::sync::Arc::new(StdMutex::new(ActionChallengeStore::new())),
        login_rate_limiter: std::sync::Arc::new(StdMutex::new(TokenBucket::default())),
        session: std::sync::Arc::new(StdMutex::new(None)),
        identity: std::sync::Arc::new(config.page_identity),
    };

    #[cfg(feature = "test-helpers")]
    let test_session = state.session.clone();
    let one_shot = config.one_shot.is_some();
    let signed_router = if let Some((_, origin, listener)) = signed {
        let mode = match config.one_shot {
            Some(one) => SignedOriginMode::OneShot(Box::new(one)),
            None => SignedOriginMode::Inbox {
                context: state
                    .ctx
                    .decision
                    .clone()
                    .ok_or(WalletError::Approval(ApprovalFailure::PresenceUnavailable))?,
                page_identity: (*state.identity).clone(),
            },
        };
        let consent = signed_origin_consent(
            mode,
            listener.identity,
            origin.as_str(),
            std::sync::Arc::new(state.clone()),
        )
        .map_err(|error| {
            RemoteServeStartError::Policy(WalletError::Approval(
                error
                    .presence_failure()
                    .unwrap_or(ApprovalFailure::PresenceUnavailable),
            ))
        })?;
        let (consent, completion) = consent.into_parts();
        let router = layer_router(
            routes::signed_router()
                .with_state(state.clone())
                .merge(consent),
        );
        Some((origin_layers(router, origin.as_str()), completion))
    } else {
        None
    };

    #[cfg(any(test, feature = "test-helpers"))]
    BIND_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let std_listener = std::net::TcpListener::bind(config.bind_addr).map_err(|e| {
        if one_shot && e.kind() == std::io::ErrorKind::AddrInUse {
            RemoteServeStartError::Policy(WalletError::Approval(ApprovalFailure::ListenerBusy))
        } else {
            RemoteServeStartError::Bind { kind: e.kind() }
        }
    })?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| RemoteServeStartError::Bind { kind: e.kind() })?;
    let local_addr = std_listener
        .local_addr()
        .map_err(|e| RemoteServeStartError::Bind { kind: e.kind() })?;
    let (router, completion) = if let Some(router) = signed_router {
        router
    } else {
        state.expected_origin = expected_https_origin(&config.rp_id, local_addr.port()).into();
        let decision = state
            .ctx
            .decision
            .clone()
            .ok_or(WalletError::Approval(ApprovalFailure::PresenceUnavailable))?;
        (build_router(state.clone(), decision), None)
    };
    let public_origin = state.expected_origin.to_string();

    let server = ListenerServer::spawn(
        "remote-approval server",
        std_listener,
        rustls_config,
        router,
    );

    tracing::info!(local_addr = %local_addr, rp_id = %config.rp_id, "remote-approval server started");

    Ok(RemoteServeHandle {
        #[cfg(feature = "test-helpers")]
        test_session,
        local_addr,
        server,
        public_origin,
        completion,
    })
}

/// Opens the approval store with the standard bounded-retry policy, mapping
/// [`ApprovalError::WriterLocked`] distinctly for the caller.
pub(crate) fn open_store(
    store_path: &std::path::Path,
) -> Result<stellar_agent_core::approval::PendingApprovalStore, ApprovalError> {
    stellar_agent_core::approval::open_with_retry(
        store_path,
        stellar_agent_core::approval::DEFAULT_RETRY_ATTEMPTS,
        stellar_agent_core::approval::DEFAULT_RETRY_BACKOFF,
    )
}

/// The `https://<rp_id>[:<port>]` origin of a listener bound on `port`.
///
/// Browsers omit the port from `Host`, `Origin` and `clientDataJSON.origin`
/// when it is the default port of the scheme, so the expected origin omits
/// [`HTTPS_DEFAULT_PORT`].
fn expected_https_origin(rp_id: &str, port: u16) -> String {
    if port == HTTPS_DEFAULT_PORT {
        format!("https://{rp_id}")
    } else {
        format!("https://{rp_id}:{port}")
    }
}

/// Admits only requests for `origin` to `router`: the check of `Origin`, then
/// around it the check of `Host`. The security headers sit outermost, so both
/// refusals carry them too.
pub(crate) fn origin_layers(router: Router, origin: &str) -> Router {
    router
        .layer(SignedOriginLayer::new(origin))
        .layer(SignedHostLayer::new(origin))
        .layer(SecurityHeadersLayer::new())
}

/// Builds the full router of the standard-testnet listener, layers included
/// (security headers, host and origin checks of `state.expected_origin`, body
/// limits, tracing).
///
/// Visible within the crate (not only this module) so tests can exercise the
/// real, fully-layered response a browser receives, in particular the CSP
/// contract, which only the layer stack applied here enforces.
pub(crate) fn build_router(
    state: RemoteServeState,
    context: std::sync::Arc<DecisionContext>,
) -> Router {
    let origin = state.expected_origin.clone();
    let router = layer_router(routes::build_router(context).with_state(state));
    origin_layers(router, &origin)
}

fn layer_router(router: Router) -> Router {
    use axum::extract::DefaultBodyLimit;
    use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

    let trace_layer = TraceLayer::new_for_http().make_span_with(
        |request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!(
                "remote_approval_request",
                method = %request.method(),
                path = stellar_agent_loopback_http::request_trace::route_label(request),
            )
        },
    );

    router
        .layer(trace_layer)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES))
}

#[cfg(test)]
mod presence_tests {
    #![allow(clippy::unwrap_used, reason = "startup refusal assertions")]
    use super::*;

    #[test]
    fn expected_https_origin_omits_default_port_443() {
        assert_eq!(
            expected_https_origin("wallet.internal", 443),
            "https://wallet.internal"
        );
    }

    #[test]
    fn expected_https_origin_includes_non_default_port() {
        assert_eq!(
            expected_https_origin("wallet.internal", 8443),
            "https://wallet.internal:8443"
        );
    }

    #[test]
    fn unsupported_presence_names_its_approval_code() {
        assert_eq!(
            RemoteServeStartError::PresenceUnsupported
                .into_wallet_error()
                .code(),
            "approval.presence_remote_unsupported"
        );
    }

    fn security_profile() -> stellar_agent_core::profile::schema::Profile {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
            "identity",
            "https://rpc.example",
            "signer",
            "default",
            "nonce",
            "default",
        )
        .build()
    }

    #[test]
    #[serial_test::serial]
    fn admission_returns_the_checked_policy_origin_and_identity() {
        use stellar_agent_core::approval::protected_fixtures::{
            ProtectedConsentFixture, SIGNED_ORIGIN, SIGNED_RP_ID,
        };
        let mut fixture = ProtectedConsentFixture::with_profile("admission", |profile| {
            profile.remote_approval = Some(
                serde_json::from_value(serde_json::json!({
                    "enabled": true, "bind": "127.0.0.1:0", "rp_id": SIGNED_RP_ID
                }))
                .unwrap(),
            );
        });
        let authenticator = stellar_agent_test_support::webauthn::fixture_authenticator();
        fixture.sign_signed_origin_policy(&[&authenticator], &[7; 32]);
        let context = ApprovalContext::from_profile(fixture.name(), fixture.profile());
        let authority = RemoteApprovalAuthority::for_profile(fixture.name()).unwrap();
        let (loaded, signed) = admit_profile(
            Some(("127.0.0.1:0".parse().unwrap(), SIGNED_RP_ID)),
            &authority,
            &context,
            Some(&fixture.authority()),
        )
        .unwrap();
        let (current, origin, listener) = signed.unwrap();
        assert!(loaded.profile() == current.profile());
        assert_eq!(origin.as_str(), SIGNED_ORIGIN);
        assert_eq!(listener.identity.cert_spki_sha256(), [7; 32]);
        assert_eq!(listener.identity.policy_digest(), current.policy().digest());
        assert_eq!(current.policy().digest(), fixture.current_policy().digest());
    }

    #[test]
    #[serial_test::serial]
    fn security_identity_compares_counterparty_key() {
        let profile = security_profile();
        let mut other = profile.clone();
        assert!(profile == other);
        other.counterparty_cache_key_id.account = "foreign".into();
        assert!(profile != other);
    }

    #[tokio::test]
    #[serial_test::serial]
    #[cfg(feature = "test-helpers")]
    async fn standalone_presence_keeps_admitted_settings() {
        use stellar_agent_core::approval::protected_fixtures::{
            ProtectedConsentFixture, SIGNED_RP_ID,
        };
        let files = tempfile::tempdir().unwrap();
        let leaf = test_helpers::pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
        let cert_path = files.path().join("cert.pem");
        let key_path = files.path().join("key.pem");
        std::fs::write(&cert_path, leaf.chain_pem()).unwrap();
        std::fs::write(&key_path, &leaf.key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut fixture = ProtectedConsentFixture::with_profile("snapshot", |profile| {
            profile.remote_approval = Some(
                serde_json::from_value(serde_json::json!({
                    "enabled": true, "bind": "127.0.0.1:32123", "rp_id": SIGNED_RP_ID,
                    "cert_path": cert_path, "key_path": key_path
                }))
                .unwrap(),
            );
        });
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &leaf.pin,
        );
        let one = PresenceConfig {
            intent: None,
            entry: fixture.payment(600_000),
            context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            authority: fixture.authority(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        };
        let (mut config, loaded, signed) = prepare_remote_presence(one).await.unwrap();
        assert_eq!(
            config.bind_addr,
            "127.0.0.1:32123".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.rp_id, SIGNED_RP_ID);
        assert_eq!(config.tls.cert_pem, leaf.chain_pem().as_bytes());
        assert!(loaded.profile() == fixture.profile());
        assert_eq!(
            signed.as_ref().unwrap().2.identity.cert_spki_sha256(),
            leaf.pin
        );
        // A later profile edit cannot replace the admitted configuration. Stop
        // at the TLS check to exercise this boundary without opening a socket.
        let mut changed = fixture.profile().clone();
        changed.remote_approval = None;
        stellar_agent_core::profile::loader::save_to_dir(
            fixture.name(),
            &changed,
            config.authority.profile_dir(),
        )
        .unwrap();
        config.tls.cert_pem.clear();
        let result = start_admitted_listener(config, loaded, signed).await;
        assert!(matches!(result, Err(RemoteServeStartError::Tls(_))));
    }

    #[test]
    #[serial_test::serial]
    fn security_identity_compares_every_field_group() {
        let profile = security_profile();
        let original = serde_json::to_value(&profile).unwrap();
        let asset = stellar_agent_core::asset_id::CanonicalAsset::classic(
            "USD",
            &stellar_strkey::ed25519::PublicKey([7; 32]).to_string(),
        )
        .unwrap()
        .to_string();
        for (field, value) in [
            ("version", serde_json::json!(3)),
            ("protections", serde_json::json!("mainnet-equivalent")),
            (
                "wallet",
                serde_json::json!({"mlock_required": true, "unlock_ttl_seconds": 17}),
            ),
            (
                "cross_check_threshold_stroops",
                serde_json::json!(12_000_000_000_u64),
            ),
            ("cross_check_thresholds", serde_json::json!({asset: "123"})),
            ("classic_fee_per_op_stroops", serde_json::json!(123)),
            ("classic_max_fee_per_op_stroops", serde_json::json!(456)),
            ("submit_timeout_seconds", serde_json::json!(17)),
            ("mcp_disabled", serde_json::json!(true)),
            (
                "smart_account_max_context_rule_scan_id",
                serde_json::json!(17),
            ),
            ("session_rule_max_horizon_ledgers", serde_json::json!(17)),
            (
                "pool_config",
                serde_json::json!({"pool_size": 1, "channels": []}),
            ),
            (
                "pool_initialization",
                serde_json::json!({"id": "init", "network_passphrase": "test", "funder": "funder", "channels": [], "seed_ready": false, "attempt": 1}),
            ),
            (
                "served_pages",
                serde_json::json!({"display_name": "other", "show_project_mark": true}),
            ),
        ] {
            let mut other = original.clone();
            other[field] = value;
            let other = serde_json::from_value(other).unwrap();
            assert!(profile != other, "{field}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn standard_context_checks_each_binding_field() {
        use stellar_agent_core::profile::schema::Profile;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut profile =
            Profile::builder_testnet_named("context", "signer", "default", "nonce", "default")
                .build();
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true, "bind": "127.0.0.1:0", "rp_id": "wallet.example"
            }))
            .unwrap(),
        );
        let authority = RemoteApprovalAuthority::for_profile("context").unwrap();
        stellar_agent_core::profile::loader::save_to_dir(
            "context",
            &profile,
            authority.profile_dir(),
        )
        .unwrap();
        let loaded = authority.load_current().unwrap();
        let context = ApprovalContext::from_profile("context", &profile);
        check_context(&context, &authority, &loaded).unwrap();
        for field in ["name", "requirements", "endpoint", "signer"] {
            let mut other = context.clone();
            match field {
                "name" => other.profile_name = "other".into(),
                "requirements" => {
                    other = ApprovalContext::from_profile("context", &security_profile());
                    other.endpoint_host = context.endpoint_host.clone();
                    other.signer_account = context.signer_account.clone();
                }
                "endpoint" => other.endpoint_host = "foreign.example".into(),
                _ => other.signer_account = Some("foreign".into()),
            }
            assert_eq!(
                check_context(&other, &authority, &loaded)
                    .unwrap_err()
                    .code(),
                "approval.presence_policy_unavailable",
                "{field}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_authority_checks_name_and_counter_path() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let authority = RemoteApprovalAuthority::for_profile("scope").unwrap();
        let protected = PresenceApprovalAuthority::for_profile("scope").unwrap();
        check_protected_authority(&authority, &protected).unwrap();
        let other = PresenceApprovalAuthority::for_profile("other").unwrap();
        assert_eq!(
            check_protected_authority(&authority, &other)
                .unwrap_err()
                .code(),
            "approval.presence_policy_unavailable"
        );
        let other = RemoteApprovalAuthority::from_paths(
            "scope".into(),
            authority.profile_dir().into(),
            sandbox.path().join("foreign-counters"),
        )
        .unwrap();
        assert_eq!(
            check_protected_authority(&other, &protected)
                .unwrap_err()
                .code(),
            "approval.presence_policy_unavailable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn one_shot_checks_authority_and_store() {
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new("scope");
        let authority = RemoteApprovalAuthority::for_profile(fixture.name()).unwrap();
        let mut one = PresenceConfig {
            intent: None,
            entry: fixture.payment(600_000),
            context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            authority: fixture.authority(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        };
        check_one_shot_scope(&one, &authority, &fixture.store_path()).unwrap();
        one.authority = PresenceApprovalAuthority::for_profile("other").unwrap();
        assert_eq!(
            check_one_shot_scope(&one, &authority, &fixture.store_path())
                .unwrap_err()
                .code(),
            "approval.presence_policy_unavailable"
        );
        one.authority = fixture.authority();
        one.store_path = fixture.home().join("foreign-store");
        assert_eq!(
            check_one_shot_scope(&one, &authority, &fixture.store_path())
                .unwrap_err()
                .code(),
            "approval.presence_policy_unavailable"
        );
    }

    fn assert_origin_rp_refusal(stored_rp: &str, requested_rp: &str) {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        let mut fixture = ProtectedConsentFixture::with_profile("rp-refusal", |profile| {
            profile.remote_approval = Some(
                serde_json::from_value(serde_json::json!({
                    "enabled": true, "bind": "127.0.0.1:0", "rp_id": stored_rp
                }))
                .unwrap(),
            );
        });
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &[7; 32],
        );
        let result = admit_profile(
            Some(("127.0.0.1:0".parse().unwrap(), requested_rp)),
            &RemoteApprovalAuthority::for_profile(fixture.name()).unwrap(),
            &ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            Some(&fixture.authority()),
        );
        assert!(matches!(
            result,
            Err(RemoteServeStartError::Policy(WalletError::Approval(
                ApprovalFailure::OriginProfileMismatch
            )))
        ));
    }

    #[test]
    #[serial_test::serial]
    fn admission_checks_stored_rp_against_origin() {
        assert_origin_rp_refusal(
            "foreign.example",
            stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
        );
    }

    #[test]
    #[serial_test::serial]
    fn admission_checks_requested_rp_against_origin() {
        assert_origin_rp_refusal(
            stellar_agent_core::approval::protected_fixtures::SIGNED_RP_ID,
            "foreign.example",
        );
    }

    #[test]
    #[serial_test::serial]
    fn security_identity_compares_pool_key() {
        let profile = security_profile();
        let mut other = profile.clone();
        other.pool_master_key_id = Some(stellar_agent_core::profile::schema::KeyringEntryRef::new(
            "pool", "foreign",
        ));
        assert!(profile != other);
    }

    #[test]
    #[serial_test::serial]
    fn security_identity_compares_remote_configuration() {
        let mut profile = security_profile();
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true, "bind": "127.0.0.1:0", "rp_id": "wallet.example"
            }))
            .unwrap(),
        );
        let original = serde_json::to_value(&profile).unwrap();
        for (field, value) in [
            ("enabled", serde_json::json!(false)),
            ("bind", serde_json::json!("127.0.0.1:8443")),
            ("rp_id", serde_json::json!("foreign.example")),
            ("cert_path", serde_json::json!("foreign.pem")),
            ("key_path", serde_json::json!("foreign-key.pem")),
            ("allowed_credentials", serde_json::json!(["foreign"])),
        ] {
            let mut other = original.clone();
            other["remote_approval"][field] = value;
            let other = serde_json::from_value(other).unwrap();
            assert!(profile != other, "{field}");
        }
        let mut other = profile.clone();
        other.remote_approval = None;
        assert!(profile != other);
    }

    #[test]
    #[serial_test::serial]
    fn remote_security_identity_refuses_substitution() {
        let profile = security_profile();
        for field in [
            "rpc_url",
            "secondary_rpc_url",
            "oracle_provider_url",
            "providers",
            "policy",
            "mcp_signer_default",
            "mcp_nonce_key_alias",
            "policy_owner_key_id",
            "attestation_key_id",
            "audit_log_hash_chain_key_id",
            "audit_log_path",
            "policy_window_state_key_id",
        ] {
            let mut other = serde_json::to_value(&profile).unwrap();
            match field {
                "rpc_url" | "secondary_rpc_url" | "oracle_provider_url" => {
                    other[field] = serde_json::json!("https://foreign.example");
                }
                "audit_log_path" => other[field] = serde_json::json!("foreign.jsonl"),
                "providers" => other[field]["primary"]["operator"] = serde_json::json!("foreign"),
                "policy" => other[field]["engine"] = serde_json::json!("noop"),
                _ => other[field]["service"] = serde_json::json!("foreign"),
            }
            let other = serde_json::from_value(other).unwrap();
            assert!(profile != other, "{field}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn mainnet_remote_refuses_before_bind() {
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                "remote-refusal",
            );
        let context = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(
                fixture.name(),
                fixture.profile(),
            ),
            fixture.store_path(),
            fixture.profile().attestation_key_id.clone(),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                fixture.name(),
                fixture.profile(),
            ),
            stellar_agent_approval_ui::decision::shared_writer(std::sync::Arc::new(StdMutex::new(
                fixture.audit_writer(),
            ))),
            None,
        );
        let config = RemoteServeConfig::new(
            "0.0.0.0:0".parse().unwrap(),
            "remote.example",
            RemoteApprovalAuthority::for_profile(fixture.name()).unwrap(),
            context,
            ProvisionedTls {
                cert_pem: vec![],
                key_pem: vec![],
                fingerprint_sha256_hex: String::new(),
            },
        );
        assert!(matches!(
            start_remote_serve(config).await,
            Err(RemoteServeStartError::PresenceUnsupported)
        ));
    }
}
