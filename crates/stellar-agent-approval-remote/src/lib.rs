//! HTTPS server for approving wallet actions from another device.
//!
//! On an approval listener the operator signs in with a passkey.
//! A session alone never approves or rejects: each decision needs a fresh assertion bound to its entry.
//! At a one-entry listener a session can cancel the waiting command.
//! A listener admits one HTTPS origin: `Host` must name it, and a write must carry it as `Origin`.
//!
//! # Whom a listener trusts
//!
//! - A standard Stellar Testnet profile trusts a credential that is enrolled in the operator store
//!   and named in the profile's `allowed_credentials`.
//! - A protected profile trusts policy credentials alone: those the owner-signed policy lists.
//!   The policy also names the origin and pins the key of the served certificate.
//!   The operator store supplies only the counter of each credential.
//!
//! An authorization check reads the current files as far as it needs them: the profile, and the
//! operator store or the policy. A removed credential therefore loses access without a restart.
//! Each login or decision that succeeds has checked its counter once, under the store lock.
//! Receipt verification and commit do not update counters.
//!
//! # What needs a restart
//!
//! A listener keeps the certificate of its start; see [`tls`].
//! At a signed origin it also keeps the policy identity.
//! After the owner signs a new policy, consent there refuses until the listener restarts.
//!
//! # Starting a listener
//!
//! - [`start_remote_serve`] serves the inbox of a profile until it is shut down.
//!   It does not ask before it opens the socket, so the caller first obtains the operator's consent to expose the inbox.
//! - [`start_remote_presence`] serves one entry to the command that waits for its consent.
//! - [`enroll_listener`] enrolls a credential for a policy that is not yet signed.
//!   The `/enroll` page of a standard-testnet listener enrolls nothing.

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
use stellar_agent_loopback_http::join_or_abort;
use stellar_agent_loopback_http::security_headers::SecurityHeadersLayer;
use stellar_agent_loopback_http::signed_origin::{SignedHostLayer, SignedOriginLayer};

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

/// Largest request body a listener accepts, in bytes; the loopback inbox has the same limit.
pub use stellar_agent_approval_ui::BODY_LIMIT_BYTES;

/// Time that open connections get to finish once a shutdown starts; then they are closed.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Extra time for the server task to end after [`SHUTDOWN_DEADLINE`]; then it is aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

struct ShutdownGuard(ServerHandle);

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// The running TLS server of one listener.
///
/// Its guard stops the server on drop, so an abandoned handle leaves no open listener.
pub(crate) struct ListenerServer {
    name: &'static str,
    guard: ShutdownGuard,
    task: JoinHandle<()>,
}

impl ListenerServer {
    /// Serves `router` over TLS on `listener`, which must be bound and nonblocking.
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

    /// Stops the server and waits for its task. A task that outlives the
    /// deadline and its grace is aborted and has ended when this returns.
    pub(crate) async fn shutdown(self) -> Result<(), String> {
        let name = self.name;
        self.guard.0.graceful_shutdown(Some(SHUTDOWN_DEADLINE));
        let task = self.task.abort_handle();
        join_or_abort(self.task, [task], SHUTDOWN_DEADLINE + SHUTDOWN_GRACE)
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
    /// Address of the socket. It may differ from the stored `bind`, and its port from the signed origin's.
    pub bind_addr: SocketAddr,
    /// WebAuthn relying-party ID: a lowercase DNS hostname whose last label is not a number.
    /// It must equal the stored one.
    pub rp_id: String,
    /// Where the stored profile and the operator store live.
    ///
    /// Startup refuses any profile directory but the default one.
    /// For a protected profile it also refuses any store path but the default one.
    pub authority: RemoteApprovalAuthority,
    /// The decision path of the loopback inbox, so both attest, persist and audit alike.
    /// Its context must describe the stored profile of `authority`.
    pub decision_context: DecisionContext,
    /// Certificate and key to serve. Startup checks the pin of a signed origin on these bytes.
    pub tls: ProvisionedTls,
    page_identity: PageIdentity,
    one_shot: Option<PresenceConfig>,
}

impl RemoteServeConfig {
    /// Assembles a configuration without checking it.
    ///
    /// [`start_remote_serve`] admits it. [`RemoteServeConfig::from_profile`] also admits it now
    /// and loads the TLS pair.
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

    /// Admits the stored profile, then loads its TLS pair.
    ///
    /// `remote` must be the stored `[remote_approval]` table.
    /// [`start_remote_serve`] repeats the admission, because the files can change in between.
    ///
    /// # Errors
    ///
    /// Refuses when the profile or policy is not admitted, `remote` differs from the stored table,
    /// or the TLS pair cannot be used. A refused admission reads and generates no TLS file.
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

    /// Sets the identity the served pages announce, which is neutral by default.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_page_identity(mut self, page_identity: PageIdentity) -> Self {
        self.page_identity = page_identity;
        self
    }

    /// Restricts the listener to the entry of one command, which receives the verified presence.
    ///
    /// Only a signed origin serves this.
    /// An otherwise admitted standard listener refuses it with [`RemoteServeStartError::PresenceUnsupported`].
    #[must_use]
    pub fn with_one_shot(mut self, config: PresenceConfig) -> Self {
        self.one_shot = Some(config);
        self
    }
}

#[derive(Clone)]
pub(crate) struct SignedListener {
    pub(crate) identity: ListenerIdentity,
    pub(crate) authority: PresenceApprovalAuthority,
}

#[derive(Clone)]
pub(crate) struct RemoteServeState {
    pub(crate) listener: Option<SignedListener>,
    pub(crate) selected_nonce: Option<std::sync::Arc<str>>,
    pub(crate) rp_id: std::sync::Arc<str>,
    /// The one origin that an assertion's `clientDataJSON.origin` may name, and that [`origin_layers`] admits.
    ///
    /// It comes from the signed policy or from [`expected_https_origin`],
    /// never from a request header, which an attacker controls.
    pub(crate) expected_origin: std::sync::Arc<str>,
    pub(crate) authority: std::sync::Arc<RemoteApprovalAuthority>,
    /// The chain at start. A profile that moved to another chain authorizes nothing.
    pub(crate) chain: Caip2,
    pub(crate) ctx: std::sync::Arc<RemoteContext>,
    pub(crate) operator_credentials: std::sync::Arc<OperatorApprovalCredentialStore>,
    pub(crate) login_challenges: std::sync::Arc<StdMutex<LoginChallengeStore>>,
    pub(crate) action_challenges: std::sync::Arc<StdMutex<ActionChallengeStore>>,
    pub(crate) login_rate_limiter: std::sync::Arc<StdMutex<TokenBucket>>,
    /// The single live session: one operator decides, and a new login replaces the earlier session.
    pub(crate) session: std::sync::Arc<StdMutex<Option<SessionState>>>,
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
/// Dropping it stops the server at once, which then releases its socket. A canceled task that owns it does the same.
/// [`RemoteServeHandle::shutdown`] lets open connections finish first.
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

    /// The origin browsers use. At a signed origin its port is the signed one, not the bound one.
    #[must_use]
    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// Takes the channel that delivers the presence of a one-entry listener.
    ///
    /// Returns `None` for an inbox and after the first call.
    pub fn take_completion(&mut self) -> Option<PresenceCompletion> {
        self.completion.take()
    }

    /// The bound socket address, with the assigned port when the configured port is 0.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and waits for the server task to end.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic string when the task does not end within the
    /// shutdown deadline or panicked.
    pub async fn shutdown(self) -> Result<(), String> {
        self.server.shutdown().await
    }
}

/// Why a remote-approval or enrollment listener did not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RemoteServeStartError {
    /// A refused profile, policy, configuration or stored entry, or the occupied socket of a one-entry
    /// or enrollment listener.
    #[error("{0}")]
    Policy(#[from] WalletError),
    /// The TLS pair cannot be loaded or generated, forms no server configuration, or does not match the pin.
    #[error("{0}")]
    Tls(#[from] TlsProvisionError),
    /// The start needs a signed approval origin and has none.
    ///
    /// The policy names no origin, a mainnet context has no policy authority, or a one-entry
    /// start has a standard profile.
    #[error("{}", ApprovalFailure::PresenceRemoteUnsupported)]
    PresenceUnsupported,
    /// The socket could not be bound or set up. A one-entry or enrollment listener reports an occupied one as `Policy`.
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
    /// The wallet error to report.
    ///
    /// `Policy` keeps its code, `Tls` maps through [`TlsProvisionError::wallet_error`], and
    /// `PresenceUnsupported` is `approval.presence_remote_unsupported`.
    /// Every other variant becomes `internal.unexpected_state` with `approve.remote_serve_start_failed`.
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

/// Refuses a context that does not describe the stored profile.
///
/// Pages and attestations use the context, and authorization uses the stored profile, so both must name one scope.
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

/// Binds the policy authority and the counter store to the profile of `authority`.
///
/// Another store path would start the counters afresh and disarm the clone check.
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

/// Admits the stored profile and, for a protected one, its current policy.
///
/// `requested` is the socket and relying party of a prepared start; `None` takes both from the profile.
/// Callers run it before the bind, so a refusal opens no socket.
/// For a protected profile it also advances the policy pin.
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
        // The two reads must see one profile, or the policy would vouch for settings it was not checked with.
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

/// Whether `current` still authorizes this listener.
///
/// The stored profile must equal the one that `current` was loaded with.
/// The context, chain, relying party, origin and certificate pin must be those of the start.
/// The policy digest may differ, so a session survives a re-signed policy that keeps these values
/// and still lists its credential.
/// A consent challenge then refuses with `approval.listener_policy_stale`; see [`signed_origin_consent`].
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
    // `load_current` refuses a disabled remote configuration, and the equality
    // of the whole profile below extends that to the profile of `current`.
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

/// Starts the inbox of a profile, or the one-entry listener that `config` selects.
///
/// The stored profile and policy are admitted against the current files, also after
/// [`RemoteServeConfig::from_profile`].
///
/// # Errors
///
/// Returns a [`RemoteServeStartError`]. A refused profile, policy, TLS pair or stored entry opens no socket.
///
/// # Panics
///
/// Panics outside a Tokio runtime when it reaches the spawn of the server task.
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

/// Starts the signed-origin listener of one command, which awaits [`RemoteServeHandle::take_completion`].
///
/// The profile and policy are admitted once, and the start keeps the settings captured then.
/// The check of the stored entry reads the policy again, so an edit during the start can still refuse it.
/// Each authorization check of the running listener reads the current files.
/// The listener decides nothing and holds no audit writer.
///
/// # Errors
///
/// Returns a [`RemoteServeStartError`] when the profile, policy, TLS pair or stored entry is refused,
/// or the socket cannot be bound or set up.
///
/// # Panics
///
/// Panics outside a Tokio runtime when it reaches the spawn of the server task.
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
    // The caller can change the public TLS fields after preparation, so the
    // pin and the pair are checked on the bytes that are served.
    if let Some((_, _, listener)) = &signed {
        tls::verify_pin(&config.tls, &listener.identity.cert_spki_sha256())?;
    }
    let rustls_config = tls::server_config(&config.tls)?;

    let chain = loaded.chain();
    let operator_credentials =
        OperatorApprovalCredentialStore::new(config.authority.credentials_path().to_path_buf());

    // An unsigned origin contains the bound port, so it is set after the bind.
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
    // Built before the bind, so a refused entry never opens a socket.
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

/// Opens the approval store, waiting briefly while another process holds it.
///
/// The store keeps its file lock until it is dropped, so a caller drops it before slow work.
pub(crate) fn open_store(
    store_path: &std::path::Path,
) -> Result<stellar_agent_core::approval::PendingApprovalStore, ApprovalError> {
    stellar_agent_core::approval::open_with_retry(
        store_path,
        stellar_agent_core::approval::DEFAULT_RETRY_ATTEMPTS,
        stellar_agent_core::approval::DEFAULT_RETRY_BACKOFF,
    )
}

/// The origin `https://<rp_id>[:<port>]` of a standard-testnet listener bound on `port`.
///
/// Port 443 is omitted, as browsers omit it from `Host`, `Origin` and `clientDataJSON.origin`.
fn expected_https_origin(rp_id: &str, port: u16) -> String {
    if port == HTTPS_DEFAULT_PORT {
        format!("https://{rp_id}")
    } else {
        format!("https://{rp_id}:{port}")
    }
}

/// Admits only requests for `origin` to `router`, by the checks of [`stellar_agent_loopback_http::signed_origin`].
///
/// The page of another site can therefore write nothing here, even with the operator's cookie.
/// A decision still rests on the origin in the signed assertion, which
/// [`verify::verify_wire_assertion`] checks on standard testnet.
/// The security headers sit outermost, so both refusals carry them too.
pub(crate) fn origin_layers(router: Router, origin: &str) -> Router {
    router
        .layer(SignedOriginLayer::new(origin))
        .layer(SignedHostLayer::new(origin))
        .layer(SecurityHeadersLayer::new())
}

/// The standard-testnet router with its layers.
///
/// `state.expected_origin` must be set, because the layers admit only that origin.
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

    /// A server task that outlives the deadline and its grace has ended when the
    /// shutdown returns.
    #[tokio::test(start_paused = true)]
    async fn shutdown_ends_a_server_task_that_outlives_the_deadline() {
        let server = ListenerServer {
            name: "test listener",
            guard: ShutdownGuard(ServerHandle::new()),
            task: tokio::spawn(std::future::pending()),
        };
        let task = server.abort_handle();
        let error = server.shutdown().await.unwrap_err();
        // Checked without yielding, so the shutdown itself waited for the end.
        assert!(task.is_finished());
        assert_eq!(
            error,
            "test listener did not stop within the shutdown deadline"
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
            business_id: None,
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
            business_id: None,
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
