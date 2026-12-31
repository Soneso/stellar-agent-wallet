//! Passkey consent of protected profiles over single-use WebAuthn challenges.
//!
//! A listener serves one of two modes. The persistent inbox records the consent
//! itself. The ceremony of one command serves one pending entry and hands the
//! verified presence to that command.
//!
//! # Where consent runs
//!
//! A loopback listener runs at `http://localhost:<port>` and only under a
//! policy without an approval origin. Under a policy that names one, its start,
//! pages and challenges refuse with `approval.origin_signed_remote`.
//!
//! A signed-origin listener ([`signed_origin_consent`]) runs at the signed
//! HTTPS origin with the [`ListenerIdentity`] that its caller captured. Its
//! [`ConsentSessionGate`] checks each request first. A challenge then loads the
//! current policy and refuses with `approval.listener_policy_stale` when the
//! policy was signed again since the capture. A rejection or revocation there
//! needs a fresh assertion, as a consent does.
//!
//! # Locks
//!
//! The policy-state lock comes before the pending store. A route reads the
//! policy under an open store only through a guard that it already holds. No
//! lock is held while the browser waits for the passkey.
//!
//! The attestation key of a page view and of an approve loads while the store
//! is closed, because its keyring can ask the owner for a password. These
//! keyring reads can run under the store lock:
//!
//! - each policy read through a guard;
//! - the reads of the context's
//!   [`ConsentRecording`](crate::decision::ConsentRecording);
//! - the attestation key that checks the handoff of a published consent;
//! - the audit anchor of a row.
//!
//! # Limits
//!
//! User verification proves that the authenticator verified its user, not that
//! the user read or understood the page. A process of the same user that holds
//! the attestation key can wrap an assertion that its own localhost page
//! obtained. Loopback listeners record signature counters without enforcing
//! them; the signed-origin gate of `stellar-agent-approval-remote` enforces
//! them.

use crate::{
    PageIdentity, PresenceStartRefusal, ServeStartError,
    auth::{AuthState, OpaqueToken, SessionPurpose, SessionState, compute_csrf},
    decision::{
        Decision, DecisionContext, Outcome, RequestIdentity, RevocationControl,
        apply_admitted_decision,
    },
    routes::{
        SESSION_ACTIVITY_NONCE, authorize_mutation, busy_page, outcome_to_response, require_session,
    },
    templates::{
        ConsentPageMode, ConsentState, DetailSurface, render_blocked_page, render_not_found_page,
        render_presence_consent_page, with_revocation_control,
    },
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};
use stellar_agent_core::{
    ApprovalFailure as Failure, WalletError,
    approval::{
        ApprovalContext, ApprovalKind, ApprovalSummaryView, ApproverIdentity, ClassicIntent,
        CurrentPresencePolicy, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, IntentView,
        ListenerIdentity, PendingApproval, PendingApprovalStore, PendingApprovalView,
        PendingPresence, PresenceApprovalAuthority, PresenceAssertionWire, PresenceListener,
        VerifiedPresence, approval_view_digest, issue_intent_presence, load_open_entry,
        open_with_retry, presence_intent_consent_view_digest, presence_origin,
        presence_policy::PolicyAdmission, process_uid_for_attestation, store_busy_or,
        verify_presence,
    },
};
use stellar_agent_loopback_http::brand::{TRUST_LINE_LOOPBACK, TRUST_LINE_SELF_HOSTED};
use stellar_agent_loopback_http::{LoopbackPair, PairBindError, PairServer};
use tokio::sync::oneshot;

#[cfg(test)]
use stellar_agent_core::approval::{issue_presence, presence_consent_view_digest};

/// What a consent ceremony for one pending entry needs.
pub struct PresenceConfig {
    /// The agent's reference from the authenticated operation, for display only.
    pub business_id: Option<String>,
    /// The entry that the command presents; the stored entry must match it.
    pub entry: PendingApproval,
    /// The authenticated intent; `None` for an entry whose consent covers its
    /// envelope.
    pub intent: Option<ClassicIntent>,
    /// The persisted profile and its network.
    pub context: ApprovalContext,
    /// The owner-signed approval policy.
    pub authority: PresenceApprovalAuthority,
    /// The pending store of the command.
    pub store_path: PathBuf,
    /// The name and mark that the page shows.
    pub page_identity: PageIdentity,
}

type Completion = oneshot::Sender<Result<VerifiedPresence, WalletError>>;

/// Loads the current policy of a loopback listener, before the listener binds or
/// creates a token.
pub(crate) fn local_policy(
    context: &ApprovalContext,
    authority: Option<&PresenceApprovalAuthority>,
) -> Result<CurrentPresencePolicy, ServeStartError> {
    let refused = || ServeStartError::Presence(PresenceStartRefusal::PolicyUnavailable);
    let current = authority
        .ok_or_else(refused)?
        .load_current()
        .map_err(|error| start_refusal(&error))?;
    context.check_policy(&current).map_err(|_| refused())?;
    if current
        .policy()
        .protections()
        .is_some_and(|body| body.approval_origin.is_some())
    {
        return Err(ServeStartError::Presence(
            PresenceStartRefusal::OriginSignedRemote,
        ));
    }
    Ok(current)
}
struct Challenge {
    pending: PendingPresence,
    view_digest: String,
}

enum Mode {
    /// The persistent inbox: a verified assertion becomes a decision in this
    /// context.
    Inbox(Arc<DecisionContext>),
    /// The ceremony of one command for the entry `nonce`, which expires at
    /// `expires_at` (Unix milliseconds).
    OneShot {
        nonce: String,
        business_id: Option<String>,
        intent: Option<Box<ClassicIntent>>,
        expires_at: u64,
        completion: Mutex<Option<Completion>>,
    },
}

impl Mode {
    fn one_shot(
        entry: &PendingApproval,
        intent: Option<ClassicIntent>,
        business_id: Option<String>,
        sender: Completion,
    ) -> Self {
        Self::OneShot {
            nonce: entry.approval_nonce.clone(),
            business_id,
            intent: intent.map(Box::new),
            expires_at: entry.expires_at_unix_ms,
            completion: Mutex::new(Some(sender)),
        }
    }

    fn purpose(&self) -> SessionPurpose {
        match self {
            Self::Inbox(_) => SessionPurpose::Inbox,
            Self::OneShot { .. } => SessionPurpose::Presence,
        }
    }

    /// Whether this listener serves the entry `nonce`; a ceremony serves only its
    /// own.
    fn serves(&self, nonce: &str) -> bool {
        match self {
            Self::Inbox(_) => true,
            Self::OneShot {
                nonce: expected, ..
            } => expected == nonce,
        }
    }
}

/// Most outstanding challenges of one listener, across its sessions and entries.
///
/// The limit bounds the listener's memory. At the limit, a new session and
/// entry pair gets no challenge until another one ends.
const MAX_OUTSTANDING_CHALLENGES: usize = 128;

/// The page that the bootstrap of a ceremony opens.
pub(crate) fn one_shot_destination(nonce: &str) -> String {
    format!("/approval/{nonce}")
}

/// The session check of a consent listener.
///
/// Each consent route calls it before anything else, so an unauthenticated
/// request changes no challenge and reads no entry.
pub trait ConsentSessionGate: Send + Sync + 'static {
    /// The session a request carries.
    type Session;

    /// The live session that `headers` carry.
    ///
    /// # Errors
    ///
    /// Returns the ready response for a request without a live session. Status
    /// `503` is reserved for a busy policy-state lock, because the caller then
    /// treats the session as still live, and a page load answers with
    /// [`crate::busy_page`] instead of the response.
    #[allow(
        clippy::result_large_err,
        reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection"
    )]
    fn session(&self, headers: &HeaderMap) -> Result<Self::Session, Response>;

    /// Authorizes a state-changing request whose CSRF value is bound to
    /// `csrf_nonce`.
    ///
    /// # Errors
    ///
    /// Returns the ready response that refuses the request.
    #[allow(
        clippy::result_large_err,
        reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection"
    )]
    fn authorize_mutation(&self, headers: &HeaderMap, csrf_nonce: &str) -> Result<(), Response>;

    /// The key that ties a challenge to `session`, so no other session can answer
    /// it.
    fn session_key(&self, session: &Self::Session) -> String;

    /// The CSRF value of `nonce`, which the page returns in
    /// `X-Stellar-Approval-CSRF`.
    fn csrf(&self, session: &Self::Session, nonce: &str) -> String;

    /// Checks a verified assertion before its approval, rejection or revocation.
    ///
    /// A gate that enforces signature counters does it here. The default
    /// accepts every assertion. The challenge is already spent, so a request
    /// that is refused here, also as busy, needs a new one.
    ///
    /// # Errors
    /// Returns a refusal when the listener does not accept the assertion.
    fn verified(&self, _presence: &VerifiedPresence) -> Result<(), WalletError> {
        Ok(())
    }

    /// [`Self::authorize_mutation`] that also returns the session and the guard
    /// that `admit` takes.
    ///
    /// A gate that reads the policy calls `admit` after its cookie and CSRF
    /// checks, so an unauthenticated request never takes the policy-state lock.
    /// It then reads the policy only through that guard, so the request takes the
    /// lock once. The default suits a gate that reads no policy.
    ///
    /// # Errors
    ///
    /// Returns the ready response that refuses the request, or the one that
    /// `admit` returns.
    #[allow(
        clippy::result_large_err,
        reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection"
    )]
    fn admitted_mutation(
        &self,
        headers: &HeaderMap,
        csrf_nonce: &str,
        admit: &dyn Fn() -> Result<PolicyAdmission, Response>,
    ) -> Result<(Self::Session, PolicyAdmission), Response> {
        self.authorize_mutation(headers, csrf_nonce)?;
        let session = self.session(headers)?;
        Ok((session, admit()?))
    }

    /// [`Self::verified`] for a request that holds `admission`.
    ///
    /// A gate that reads the policy must read it through `admission`.
    ///
    /// # Errors
    /// As [`Self::verified`].
    fn verified_admitted(
        &self,
        presence: &VerifiedPresence,
        admission: &PolicyAdmission,
    ) -> Result<(), WalletError> {
        let _ = admission;
        self.verified(presence)
    }
}

/// The gate of the loopback listeners: session cookie, CSRF value and session
/// proof.
impl ConsentSessionGate for Mutex<AuthState> {
    type Session = SessionState;

    fn session(&self, headers: &HeaderMap) -> Result<SessionState, Response> {
        require_session(self, headers)
    }

    fn authorize_mutation(&self, headers: &HeaderMap, csrf_nonce: &str) -> Result<(), Response> {
        authorize_mutation(self, headers, csrf_nonce)
    }

    fn session_key(&self, session: &SessionState) -> String {
        session.session_id.to_hex()
    }

    fn csrf(&self, session: &SessionState, nonce: &str) -> String {
        compute_csrf(&session.csrf_key, nonce)
    }
}

/// Where a listener serves, which selects how its challenges are issued.
enum Site {
    Loopback,
    /// The signed HTTPS origin, with the identity that its caller captured.
    Signed(ListenerIdentity),
}

impl Site {
    /// What a page of this site says about where it comes from.
    fn trust_line(&self) -> &'static str {
        match self {
            Self::Loopback => TRUST_LINE_LOOPBACK,
            Self::Signed(_) => TRUST_LINE_SELF_HOSTED,
        }
    }
}

pub(crate) struct PresenceState<G: ConsentSessionGate = Mutex<AuthState>> {
    auth: Arc<G>,
    context: ApprovalContext,
    authority: PresenceApprovalAuthority,
    store_path: PathBuf,
    identity: Arc<PageIdentity>,
    origin: String,
    site: Site,
    challenges: Mutex<HashMap<(String, String), Challenge>>,
    mode: Mode,
}

impl PresenceState {
    pub(crate) fn inbox(
        auth: Arc<Mutex<AuthState>>,
        ctx: Arc<DecisionContext>,
        identity: Arc<PageIdentity>,
        port: u16,
    ) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            auth,
            context: ctx.context.clone(),
            authority: ctx.presence_authority.clone()?,
            store_path: ctx.store_path.clone(),
            identity,
            origin: presence_origin(port),
            site: Site::Loopback,
            challenges: Mutex::new(HashMap::new()),
            mode: Mode::Inbox(ctx),
        }))
    }
}

impl<G: ConsentSessionGate> PresenceState<G> {
    /// Drops every outstanding challenge for the entry `nonce`, in every session.
    ///
    /// The caller authorizes its request first, so a failed login cannot end a
    /// ceremony.
    pub(crate) fn discard(&self, nonce: &str) {
        if let Ok(mut challenges) = self.challenges.lock() {
            challenges.retain(|(_, n), _| n != nonce);
        }
    }

    /// Reads the current policy, then the intent, and opens the pending store
    /// last.
    ///
    /// A request that holds a guard passes it as `admission`. Without one the
    /// load advances the policy pin, and a signed-origin listener whose captured
    /// policy is stale refuses.
    fn snapshot(
        &self,
        nonce: &str,
        admission: Option<&PolicyAdmission>,
    ) -> Result<
        (
            PendingApprovalStore,
            CurrentPresencePolicy,
            Option<ClassicIntent>,
        ),
        WalletError,
    > {
        if !self.mode.serves(nonce) {
            return Err(failure(Failure::PresenceChanged));
        }
        let current = match admission {
            Some(admission) => self.authority.load_admitted(admission)?,
            None => self.authority.load_current()?,
        };
        self.context.check_policy(&current)?;
        if matches!(self.site, Site::Loopback)
            && current
                .policy()
                .protections()
                .is_some_and(|body| body.approval_origin.is_some())
        {
            return Err(failure(Failure::OriginSignedRemote));
        }
        if admission.is_none()
            && let Site::Signed(listener) = &self.site
            && (listener.policy_digest() != current.policy().digest()
                || current
                    .policy()
                    .protections()
                    .and_then(|body| body.approval_cert_spki_sha256)
                    != Some(listener.cert_spki_sha256()))
        {
            return Err(failure(Failure::ListenerPolicyStale));
        }
        let intent = match &self.mode {
            Mode::Inbox(context) => context.lookup_intent(nonce, &current)?,
            Mode::OneShot { intent, .. } => intent.as_deref().cloned(),
        };
        let store = open_store(&self.store_path)?;
        // An installed lookup already refuses an intent of another chain or
        // policy. This check covers the intent of a ceremony too, which no
        // lookup read.
        if let Some(entry) = store.get(nonce)
            && !intent_in_scope(entry, intent.as_ref(), &self.context, &current)
        {
            return Err(failure(Failure::PresenceChanged));
        }
        Ok((store, current, intent))
    }

    /// Completes a consent that an earlier assertion attested but did not
    /// finish.
    ///
    /// It acts only when `error` says that the challenge is consumed and the
    /// inbox holds an attested value entry. It writes no row. The answer stays
    /// `error`, unless the completion fails or a lock that another request
    /// holds stops the read of the entry. That read answers busy, so the owner
    /// repeats the request.
    fn recover_consumed(
        &self,
        nonce: &str,
        admission: PolicyAdmission,
        error: WalletError,
    ) -> WalletError {
        let Mode::Inbox(context) = &self.mode else {
            return error;
        };
        if error.code() != "approval.presence_consumed" {
            return error;
        }
        let (store, current, _) = match self.snapshot(nonce, Some(&admission)) {
            Ok(snapshot) => snapshot,
            Err(busy) if crate::decision::is_policy_busy(&busy) => return busy,
            Err(_) => return error,
        };
        if !store.get(nonce).is_some_and(|entry| {
            entry.attestation_blob_b64.is_some()
                && crate::decision::needs_durable_consent(&context.context, &entry.kind)
        }) {
            return error;
        }
        match crate::decision::complete_consent(
            context,
            store,
            &current,
            nonce,
            admission,
            crate::decision::ConsentRowSource::Recovered,
        ) {
            Ok(()) => error,
            Err(completion) => {
                tracing::warn!(code = %completion.code(), "assertion: consent completion failed");
                completion
            }
        }
    }

    /// The attestation key for the page of an attested trustline clawback opt-in;
    /// `None` for any other entry.
    ///
    /// The store closes before the key loads, because the keyring can prompt the
    /// operator.
    fn reshow_key(
        &self,
        nonce: &str,
        admission: &PolicyAdmission,
    ) -> Result<Option<impl std::ops::Deref<Target = Vec<u8>>>, WalletError> {
        let attested_opt_in = open_store(&self.store_path)?
            .get(nonce)
            .is_some_and(|entry| {
                entry.attestation_blob_b64.is_some()
                    && matches!(entry.kind, ApprovalKind::TrustlineClawbackOptIn { .. })
            });
        if !attested_opt_in {
            return Ok(None);
        }
        let current = self.authority.load_admitted(admission)?;
        stellar_agent_core::approval::load_attestation_key(
            &current.profile().attestation_key_id,
            &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                &self.context.profile_name,
                current.profile(),
            ),
        )
        .map(Some)
    }

    /// The response to a decision outcome.
    ///
    /// The shared text for an entry of another operating-system user names a
    /// command. The reader at a signed origin cannot run it on the wallet host,
    /// so that site has its own text.
    fn outcome_response(&self, outcome: Outcome) -> Response {
        match (&self.site, outcome) {
            (Site::Signed(_), Outcome::UserMismatch) => Json(json!({
                "status": "user_mismatch",
                "message": "This request belongs to another user of the wallet host.",
            }))
            .into_response(),
            (_, outcome) => outcome_to_response(outcome),
        }
    }

    /// The response to a refused consent request, in the same form as the inbox
    /// decisions use.
    fn error_response(&self, error: &WalletError) -> Response {
        self.outcome_response(
            crate::decision::presence_refusal(error)
                .unwrap_or_else(|| crate::decision::entry_outcome(error)),
        )
    }

    /// The detail page of an entry that takes no passkey consent here.
    ///
    /// Only the loopback inbox shows decision buttons on it. A signed-origin
    /// rejection needs an assertion, which this page cannot run, and a ceremony
    /// takes no other decision.
    fn settled_page(
        &self,
        view: &PendingApprovalView,
        session: &G::Session,
        consent: &ConsentState,
    ) -> Response {
        let csrf = self.auth.csrf(session, &view.approval_nonce);
        let html = match (&self.mode, &self.site) {
            // The page offers no approve, so it carries no view digest.
            (Mode::Inbox(_), Site::Loopback) => crate::templates::render_detail_page(
                view,
                &self.context,
                &csrf,
                &self.auth.csrf(session, SESSION_ACTIVITY_NONCE),
                consent,
                None,
                &self.identity,
            ),
            (_, site) => crate::templates::render_detail_page_with(
                view,
                &self.context,
                &csrf,
                consent,
                None,
                &self.identity,
                match site {
                    Site::Loopback => DetailSurface::Loopback {
                        activity_csrf_hex: "",
                        decisions: false,
                    },
                    Site::Signed(_) => DetailSurface::SignedOrigin,
                },
            ),
        };
        Html(html).into_response()
    }
}

/// Opens the pending store of a consent route or of a ceremony's start.
///
/// # Errors
/// Returns `approval.presence_policy_busy` while another request holds the
/// store, so a lock that only delays is not reported as a broken store. A store
/// that cannot be read gives `approval.presence_unavailable`.
fn open_store(path: &std::path::Path) -> Result<PendingApprovalStore, WalletError> {
    open_with_retry(path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF).map_err(|error| {
        store_busy_or(&error, |error| {
            tracing::warn!(%error, "presence: approval store open failed");
            failure(Failure::PresenceUnavailable)
        })
    })
}

/// A running loopback ceremony and the completion that its command awaits.
///
/// # Drop behavior
///
/// Dropping the handle aborts both listeners at once, without waiting for open
/// connections. Call [`PresenceHandle::shutdown`] to let them finish.
pub struct PresenceHandle {
    bootstrap_url: String,
    completion: Option<oneshot::Receiver<Result<VerifiedPresence, WalletError>>>,
    server: Option<PairServer>,
}

impl std::fmt::Debug for PresenceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetPresenceHandle")
            .finish_non_exhaustive()
    }
}

impl PresenceHandle {
    /// Observes listener task completion before shutdown consumes the server.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> Option<[tokio::task::AbortHandle; 2]> {
        self.server.as_ref().map(PairServer::listener_tasks)
    }

    /// The URL that starts the ceremony.
    ///
    /// It carries the one-time bootstrap token, so the caller passes it only to
    /// the browser opener.
    #[must_use]
    pub fn bootstrap_url(&self) -> &str {
        &self.bootstrap_url
    }

    /// Waits for the outcome of the ceremony until `deadline`.
    ///
    /// # Errors
    /// Returns the refusal that ended the ceremony, or
    /// `approval.presence_expired` at `deadline`. A listener that ended early
    /// gives `approval.presence_unavailable`, and a second call gives
    /// `approval.presence_consumed`.
    pub async fn await_presence(
        &mut self,
        deadline: Instant,
    ) -> Result<VerifiedPresence, WalletError> {
        let receiver = self
            .completion
            .take()
            .ok_or_else(|| failure(Failure::PresenceConsumed))?;
        await_completion(receiver, deadline).await
    }

    /// Stops both listeners and waits up to five seconds for them. A listener
    /// task that runs longer is aborted.
    ///
    /// A second call does nothing.
    ///
    /// # Errors
    /// Returns `approval.presence_unavailable` when a listener failed or did
    /// not stop in time. Both listener tasks have ended in that case too.
    pub async fn shutdown(&mut self) -> Result<(), WalletError> {
        if let Some(server) = self.server.take() {
            server.shutdown();
            match server.join_with_timeout(crate::SHUTDOWN_DEADLINE).await {
                Ok(Ok(())) => {}
                _ => return Err(failure(Failure::PresenceUnavailable)),
            }
        }
        Ok(())
    }
}

async fn await_completion(
    receiver: oneshot::Receiver<Result<VerifiedPresence, WalletError>>,
    deadline: Instant,
) -> Result<VerifiedPresence, WalletError> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), receiver)
        .await
        .map_err(|_| failure(Failure::PresenceExpired))?
        .map_err(|_| failure(Failure::PresenceUnavailable))?
}

/// The start refusal of a policy, store or entry check.
///
/// An entry that is no longer pending as presented counts as changed. A failure
/// without its own refusal is reported as unavailable.
fn start_refusal(error: &WalletError) -> ServeStartError {
    let refusal = match error {
        WalletError::Approval(Failure::PresencePolicyUnavailable) => {
            PresenceStartRefusal::PolicyUnavailable
        }
        WalletError::Approval(Failure::PresencePolicyBusy) => PresenceStartRefusal::PolicyBusy,
        WalletError::Approval(Failure::OriginSignedRemote) => {
            PresenceStartRefusal::OriginSignedRemote
        }
        WalletError::Approval(Failure::ListenerPolicyStale) => {
            PresenceStartRefusal::ListenerPolicyStale
        }
        WalletError::Approval(
            Failure::PresenceChanged
            | Failure::NotFound { .. }
            | Failure::Expired { .. }
            | Failure::AlreadyAttested { .. }
            | Failure::Rejected { .. }
            | Failure::Consumed { .. }
            | Failure::UserMismatch { .. },
        ) => PresenceStartRefusal::Changed,
        _ => PresenceStartRefusal::Unavailable,
    };
    ServeStartError::Presence(refusal)
}

/// Starts a loopback ceremony for one pending entry.
///
/// The stored entry must be pending and show the terms that `config` presents
/// under the current policy. Its intent must belong to the same chain and
/// policy. The listener then binds `127.0.0.1` and `[::1]` on one free port,
/// because the page runs at `http://localhost:<port>` and a browser may reach
/// either address. Both serve the same session and close together. The
/// bootstrap token is created last. The pending store is closed while the
/// browser waits.
///
/// # Errors
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::PolicyUnavailable`]: the signed policy cannot be
///   verified for the profile and its network.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::PolicyBusy`]: the
///   policy-state lock or the pending store stays busy through the retries.
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::OriginSignedRemote`]: the policy names an approval
///   origin.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::Changed`]: the
///   stored entry is not pending as presented.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::Unavailable`]:
///   the store or the user of this process cannot be read.
/// - [`ServeStartError::LoopbackPair`]: no port could be held on both loopback
///   addresses.
pub async fn start_presence(config: PresenceConfig) -> Result<PresenceHandle, ServeStartError> {
    start_presence_with(config, || LoopbackPair::bind(0)).await
}

/// [`start_presence`] with a replaceable bind, so a test can see that a refusal
/// comes before it.
async fn start_presence_with<B, F>(
    config: PresenceConfig,
    bind_pair: B,
) -> Result<PresenceHandle, ServeStartError>
where
    B: FnOnce() -> F,
    F: Future<Output = Result<LoopbackPair, PairBindError>>,
{
    let current = local_policy(&config.context, Some(&config.authority))?;
    let store = open_store(&config.store_path).map_err(|error| start_refusal(&error))?;
    check_presented_entry(
        &config.context,
        &store,
        &current,
        &config.entry,
        config.intent.as_ref(),
    )?;
    drop(store);
    let pair = bind_pair().await.map_err(ServeStartError::LoopbackPair)?;
    let address = pair.v4_addr();
    let token = OpaqueToken::generate();
    let bootstrap_url = format!(
        "{}/bootstrap/{}",
        presence_origin(address.port()),
        token.to_hex()
    );
    let (sender, completion) = oneshot::channel();
    let destination = one_shot_destination(&config.entry.approval_nonce);
    let state = Arc::new(PresenceState {
        auth: Arc::new(Mutex::new(AuthState::new(token, SessionPurpose::Presence))),
        context: config.context,
        authority: config.authority,
        store_path: config.store_path,
        identity: Arc::new(config.page_identity),
        origin: presence_origin(address.port()),
        site: Site::Loopback,
        challenges: Mutex::new(HashMap::new()),
        mode: Mode::one_shot(&config.entry, config.intent, config.business_id, sender),
    });
    let router = routes(state.clone())
        .route(
            "/bootstrap/{token}",
            get(bootstrap).with_state((state.clone(), destination)),
        )
        .route(
            "/approval/{nonce}",
            get(detail_get).with_state(state.clone()),
        )
        .route(
            "/approval/{nonce}/approve",
            post(stale_approve).with_state(state.clone()),
        )
        .route(
            "/static/app-shared.js",
            get(app_shared_script).with_state(state.clone()),
        )
        .route("/static/app.js", get(app_script).with_state(state))
        .route(
            "/static/session-bootstrap.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/javascript")],
                    crate::web::SESSION_BOOTSTRAP_JS,
                )
            }),
        );
    let router = layers(router, address);
    Ok(PresenceHandle {
        bootstrap_url,
        completion: Some(completion),
        server: Some(pair.serve(router)),
    })
}

/// Checks that the stored entry is still the one that the command presents.
fn check_presented<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    presented: &PendingApproval,
) -> Result<(), ServeStartError> {
    let (store, current, intent) = state
        .snapshot(&presented.approval_nonce, None)
        .map_err(|error| start_refusal(&error))?;
    check_presented_entry(&state.context, &store, &current, presented, intent.as_ref())
}

/// [`load_open_entry`] for the user of this process.
fn live_entry(store: &PendingApprovalStore, nonce: &str) -> Result<PendingApproval, WalletError> {
    let uid = process_uid_for_attestation().map_err(|_| failure(Failure::PresenceUnavailable))?;
    load_open_entry(store, nonce, &ApproverIdentity::OsUid(uid), &[])
}

/// Whether `entry` and `intent` belong together.
///
/// An entry that signs an intent needs one of the chain of `context` and of the
/// `current` policy. Any other entry must have none.
fn intent_in_scope(
    entry: &PendingApproval,
    intent: Option<&ClassicIntent>,
    context: &ApprovalContext,
    current: &CurrentPresencePolicy,
) -> bool {
    entry.signs_intent() == intent.is_some()
        && intent.is_none_or(|intent| {
            intent.base().chain_id() == context.chain_id
                && *intent.base().policy_digest() == current.policy().digest()
        })
}

fn check_presented_entry(
    context: &ApprovalContext,
    store: &PendingApprovalStore,
    current: &CurrentPresencePolicy,
    presented: &PendingApproval,
    intent: Option<&ClassicIntent>,
) -> Result<(), ServeStartError> {
    let entry =
        live_entry(store, &presented.approval_nonce).map_err(|error| start_refusal(&error))?;
    if !intent_in_scope(&entry, intent, context, current) {
        return Err(ServeStartError::Presence(PresenceStartRefusal::Changed));
    }
    let binding = context.binding();
    let stored = presence_intent_consent_view_digest(&entry, &binding, current.policy(), intent)
        .map_err(|error| start_refusal(&error))?;
    let presented =
        presence_intent_consent_view_digest(presented, &binding, current.policy(), intent)
            .map_err(|error| start_refusal(&error))?;
    if stored != presented {
        return Err(ServeStartError::Presence(PresenceStartRefusal::Changed));
    }
    Ok(())
}

/// What a signed-origin listener does with a verified assertion.
#[non_exhaustive]
pub enum SignedOriginMode {
    /// The persistent inbox: an assertion approves, rejects or revokes through
    /// `context`, attributed to the remote surface.
    Inbox {
        /// The decision context of the served profile, with its presence
        /// authority.
        context: Arc<DecisionContext>,
        /// The name and mark that the pages show.
        page_identity: PageIdentity,
    },
    /// The ceremony of one command. The first verified presence or cancellation
    /// goes to the returned [`PresenceCompletion`]; a failed assertion leaves
    /// the ceremony open.
    OneShot(Box<PresenceConfig>),
}

/// The routes of a signed-origin listener and the completion of its ceremony.
pub struct SignedOriginConsent {
    router: Router,
    completion: Option<PresenceCompletion>,
}

impl std::fmt::Debug for SignedOriginConsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedOriginConsent")
            .field("one_shot", &self.completion.is_some())
            .finish_non_exhaustive()
    }
}

impl SignedOriginConsent {
    /// The routes, and the completion of a ceremony; `None` for the inbox.
    pub fn into_parts(self) -> (Router, Option<PresenceCompletion>) {
        (self.router, self.completion)
    }
}

/// The outcome of a signed-origin ceremony.
pub struct PresenceCompletion(oneshot::Receiver<Result<VerifiedPresence, WalletError>>);

impl std::fmt::Debug for PresenceCompletion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceCompletion").finish_non_exhaustive()
    }
}

impl PresenceCompletion {
    /// Waits for the outcome of the ceremony until `deadline`.
    ///
    /// # Errors
    /// Returns the refusal that ended the ceremony, or
    /// `approval.presence_expired` at `deadline`. A listener that ended early
    /// gives `approval.presence_unavailable`.
    pub async fn await_presence(self, deadline: Instant) -> Result<VerifiedPresence, WalletError> {
        await_completion(self.0, deadline).await
    }
}

/// Builds the consent routes of the signed `origin`.
///
/// `listener` is the identity captured from the policy that signs `origin`, and
/// `gate` checks the session of each request. A ceremony refuses here unless its
/// stored entry is the one that the command presents.
///
/// The router serves:
///
/// - `GET /approval/{nonce}` and the challenge, assertion and cancel actions
///   below it;
/// - `GET /static/mainnet-presence.js`, `/static/revoke.js` and
///   `/static/revoke.css`;
/// - for the inbox, `POST /approval/{nonce}/reject` and
///   `POST /approval/{nonce}/revoke`, each only with a fresh assertion.
///
/// The caller must also:
///
/// - serve `/static/app-shared.js` and `/static/app.js`, which the pages load;
/// - install the `Host`, `Origin`, security header and body limit layers for
///   `origin`, because this router has none.
///
/// # Errors
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::PolicyUnavailable`]: an inbox context has no
///   presence authority, or a ceremony cannot verify the signed policy for its
///   profile.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::PolicyBusy`]: the
///   policy-state lock or the pending store of a ceremony stays busy through the
///   retries.
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::ListenerPolicyStale`]: the policy of a ceremony was
///   signed again since `listener` was captured.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::Changed`]: the
///   stored entry of a ceremony is not pending as presented.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::Unavailable`]: a
///   ceremony cannot read the store.
pub fn signed_origin_consent<G: ConsentSessionGate>(
    mode: SignedOriginMode,
    listener: ListenerIdentity,
    origin: &str,
    gate: Arc<G>,
) -> Result<SignedOriginConsent, ServeStartError> {
    match mode {
        SignedOriginMode::Inbox {
            context,
            page_identity,
        } => {
            let authority = context
                .presence_authority
                .clone()
                .ok_or(ServeStartError::Presence(
                    PresenceStartRefusal::PolicyUnavailable,
                ))?;
            let decisions = Arc::clone(&context);
            let state = Arc::new(PresenceState {
                auth: gate,
                context: context.context.clone(),
                authority,
                store_path: context.store_path.clone(),
                identity: Arc::new(page_identity),
                origin: origin.to_owned(),
                site: Site::Signed(listener),
                challenges: Mutex::new(HashMap::new()),
                mode: Mode::Inbox(context),
            });
            let router = signed_origin_routes(state.clone())
                .route(
                    "/approval/{nonce}/revoke",
                    post(signed_revoke::<G>).with_state((state.clone(), decisions.clone())),
                )
                .route(
                    "/approval/{nonce}/reject",
                    post(signed_reject::<G>).with_state((state, decisions)),
                );
            Ok(SignedOriginConsent {
                router,
                completion: None,
            })
        }
        SignedOriginMode::OneShot(config) => {
            let config = *config;
            let (sender, completion) = oneshot::channel();
            let state = Arc::new(PresenceState {
                auth: gate,
                context: config.context,
                authority: config.authority,
                store_path: config.store_path,
                identity: Arc::new(config.page_identity),
                origin: origin.to_owned(),
                site: Site::Signed(listener),
                challenges: Mutex::new(HashMap::new()),
                mode: Mode::one_shot(&config.entry, config.intent, config.business_id, sender),
            });
            check_presented(&state, &config.entry)?;
            Ok(SignedOriginConsent {
                router: signed_origin_routes(state),
                completion: Some(PresenceCompletion(completion)),
            })
        }
    }
}

fn signed_origin_routes<G: ConsentSessionGate>(state: Arc<PresenceState<G>>) -> Router {
    routes(state.clone())
        .route(
            "/static/revoke.js",
            get(revoke_script::<G>).with_state(state.clone()),
        )
        .route(
            "/static/revoke.css",
            get(revoke_style::<G>).with_state(state.clone()),
        )
        .route("/approval/{nonce}", get(detail_get::<G>).with_state(state))
}

fn layers(router: Router, address: SocketAddr) -> Router {
    crate::loopback_layers(
        router,
        address,
        |request| tracing::info_span!("mainnet_presence_request", method = %request.method(), path = stellar_agent_loopback_http::request_trace::route_label(request)),
    )
}

pub(crate) fn routes<G: ConsentSessionGate>(state: Arc<PresenceState<G>>) -> Router {
    Router::new()
        .route("/approval/{nonce}/challenge", post(challenge::<G>))
        .route("/approval/{nonce}/assertion", post(assertion::<G>))
        .route("/approval/{nonce}/cancel", post(cancel::<G>))
        .route("/static/mainnet-presence.js", get(script::<G>))
        .with_state(state)
}

fn failure(value: Failure) -> WalletError {
    WalletError::Approval(value)
}
fn now_ms() -> Result<u64, WalletError> {
    stellar_agent_core::timefmt::now_unix_ms().map_err(|_| failure(Failure::PresenceUnavailable))
}

/// Reads the session again after the gate authorized the request.
///
/// A `503` of the gate is a busy policy-state lock and answers
/// `approval.presence_policy_busy`. Any other refusal means that the session
/// ended, which answers `approval.presence_consumed`.
fn session_again<G: ConsentSessionGate>(
    gate: &G,
    headers: &HeaderMap,
) -> Result<G::Session, WalletError> {
    gate.session(headers).map_err(|response| {
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            failure(Failure::PresencePolicyBusy)
        } else {
            failure(Failure::PresenceConsumed)
        }
    })
}

#[must_use]
fn refusal_status(failure: &Failure) -> StatusCode {
    match failure {
        Failure::PresenceRequired
        | Failure::PresenceInvalid
        | Failure::PresenceBrowserRequired
        | Failure::PresenceCanceled
        | Failure::PresenceRemoteUnsupported
        | Failure::ListenerPolicyStale
        | Failure::OriginSignedRemote => StatusCode::FORBIDDEN,
        Failure::PresenceExpired | Failure::PresenceConsumed | Failure::PresenceChanged => {
            StatusCode::CONFLICT
        }
        Failure::PresencePolicyUnavailable
        | Failure::PresencePolicyBusy
        | Failure::PresenceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// The HTTP status of the presence refusal whose stable code is `code`; `500` for
/// any other code.
///
/// `403` means that a retry of the same request cannot succeed. `409` means that
/// the challenge or entry changed or ended. `503` means that the policy or store
/// cannot be read or stays busy.
#[must_use]
pub fn refusal_status_of_code(code: &str) -> StatusCode {
    crate::decision::presence_refusal_failure(code)
        .map_or(StatusCode::INTERNAL_SERVER_ERROR, |failure| {
            refusal_status(&failure)
        })
}

async fn bootstrap(
    State((state, destination)): State<(Arc<PresenceState>, String)>,
    Path(token): Path<String>,
) -> Response {
    let Ok(auth) = state.auth.lock() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    bootstrap_exchange(auth, &token, &destination)
}

/// Exchanges the bootstrap `token` for a session and answers the page that opens
/// `destination`.
///
/// Any other token answers a bare `404`.
pub(crate) fn bootstrap_exchange(
    mut auth: std::sync::MutexGuard<'_, AuthState>,
    token: &str,
    destination: &str,
) -> Response {
    let now = auth.now();
    let Some(session) = auth.exchange_bootstrap(token, now) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cookie = auth.set_cookie_value(&session);
    let purpose = auth.purpose();
    drop(auth);
    let html = crate::templates::render_session_bootstrap_destination(
        &session.session_proof.to_hex(),
        purpose,
        destination,
    );
    ([(header::SET_COOKIE, cookie)], Html(html)).into_response()
}

async fn detail_get<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    match state.auth.session(&headers) {
        Ok(session) => detail(&state, &session, &nonce),
        // The gate reserves this status for a busy lock.
        Err(busy) if busy.status() == StatusCode::SERVICE_UNAVAILABLE => {
            busy_page(&state.identity, state.site.trust_line())
        }
        Err(response) => response,
    }
}

/// The page of the entry `nonce`.
///
/// An entry that awaits consent gets the consent page. An expired, rejected,
/// spent, inconsistent or attested entry gets its detail card, which shows the
/// approval message only after the stored consent verifies against the current
/// signed policy.
///
/// In the inbox, an entry whose durable record is revoked gets the page of a
/// blocked request while it awaits consent, and after a consent that needs a
/// durable record. A rejected or spent entry keeps its detail card, because
/// nothing of it can be approved or stopped.
///
/// A nonce without an entry answers `404`. A ceremony refuses any nonce but its
/// own with `approval.presence_changed`. While another request holds a lock that
/// the page needs, it answers [`busy_page`].
pub(crate) fn detail<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    session: &G::Session,
    nonce: &str,
) -> Response {
    match render_detail(state, session, nonce) {
        Ok(response) => response,
        Err(error) if crate::decision::is_policy_busy(&error) => {
            busy_page(&state.identity, state.site.trust_line())
        }
        Err(error) => state.error_response(&error),
    }
}

/// Renders the page of `nonce`.
///
/// When the entry signs an intent, the page shows the authenticated intent
/// instead of the envelope summary. The digest on the page covers the same
/// intent, so a consent stands for exactly the terms that the page shows.
fn render_detail<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    session: &G::Session,
    nonce: &str,
) -> Result<Response, WalletError> {
    if !state.mode.serves(nonce) {
        return Err(failure(Failure::PresenceChanged));
    }
    // One shared guard, taken before the pending store, covers every policy read
    // of the page.
    let admission = state.authority.admit()?;
    let key = state.reshow_key(nonce, &admission)?;
    let trust_line = state.site.trust_line();
    let blocked = || Html(render_blocked_page(&state.identity, trust_line)).into_response();
    let (store, current, stored_intent) = match state.snapshot(nonce, Some(&admission)) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let (title, message) = match crate::decision::entry_outcome(&error) {
                Outcome::PolicyResigned => (
                    "The rules were signed again",
                    stellar_agent_core::error::OPERATION_POLICY_RESIGNED_MESSAGE,
                ),
                Outcome::EnrolledSignerMismatch => (
                    "The enrolled signer changed",
                    stellar_agent_core::error::ENROLLED_SIGNER_MISMATCH_MESSAGE,
                ),
                Outcome::AlreadyResolved { .. } => (
                    crate::templates::SETTLED_TITLE,
                    crate::templates::SETTLED_MESSAGE,
                ),
                Outcome::Revoked if matches!(state.mode, Mode::Inbox(_)) => return Ok(blocked()),
                _ => return Err(error),
            };
            return Ok(Html(crate::templates::render_undecidable_page(
                title,
                message,
                "",
                &state.identity,
                trust_line,
            ))
            .into_response());
        }
    };
    let intent = stored_intent.as_ref();
    let Some(view) = store
        .snapshot(now_ms()?)
        .into_iter()
        .find(|view| view.approval_nonce == nonce)
    else {
        drop(store);
        return Ok((
            StatusCode::NOT_FOUND,
            Html(render_not_found_page(&state.identity, trust_line)),
        )
            .into_response());
    };
    if view.attested {
        let consent = match verified_consent_state(
            state,
            &store,
            &current,
            nonce,
            key.as_ref().map(|key| key.as_slice()),
            &admission,
            intent,
        ) {
            Ok(consent) => consent,
            Err(error) if crate::decision::presence_refusal(&error).is_some() => {
                return Err(error);
            }
            Err(_) => ConsentState::NotSettled,
        };
        let consent = match &state.mode {
            Mode::Inbox(context)
                if consent != ConsentState::NotSettled
                    && store.get(nonce).is_some_and(|entry| {
                        crate::decision::needs_durable_consent(&context.context, &entry.kind)
                    }) =>
            {
                // A value approval shows as approved only once its durable
                // consent is complete.
                drop(key);
                match crate::decision::complete_consent(
                    context,
                    store,
                    &current,
                    nonce,
                    admission,
                    crate::decision::ConsentRowSource::Recovered,
                ) {
                    Ok(()) => consent,
                    // Another request holds the store or the window lock, so
                    // the page answers busy and its next load retries the
                    // completion.
                    Err(error) if crate::decision::is_policy_busy(&error) => return Err(error),
                    Err(WalletError::Approval(Failure::Revoked { .. })) => return Ok(blocked()),
                    Err(error) => {
                        tracing::warn!(code = %error.code(), "stored page: consent completion failed");
                        ConsentState::NotSettled
                    }
                }
            }
            _ => {
                drop(store);
                consent
            }
        };
        return Ok(state.settled_page(&view, session, &consent));
    }
    if view.expired
        || matches!(
            view.summary,
            ApprovalSummaryView::Rejected { .. }
                | ApprovalSummaryView::Consumed { .. }
                | ApprovalSummaryView::Inconsistent { .. }
        )
    {
        drop(store);
        return Ok(state.settled_page(&view, session, &ConsentState::NotSettled));
    }
    let consent = live_entry(&store, nonce).and_then(|entry| {
        let digest = presence_intent_consent_view_digest(
            &entry,
            &state.context.binding(),
            current.policy(),
            intent,
        )?;
        Ok((entry, digest))
    });
    drop(store);
    let (entry, digest) = match consent {
        Ok(consent) => consent,
        Err(error) if crate::decision::presence_refusal(&error).is_some() => return Err(error),
        Err(_) => return Ok(state.settled_page(&view, session, &ConsentState::NotSettled)),
    };
    let mut data = json!({
        "nonce": nonce,
        "csrf": state.auth.csrf(session, nonce),
        "consent_view_digest": hex::encode(digest),
        "storageKey": state.mode.purpose().proof_storage_key(),
        "mode": match state.mode {
            Mode::Inbox(_) => "inbox",
            Mode::OneShot { .. } => "one_shot",
        },
    });
    if matches!(state.site, Site::Signed(_)) {
        // The page then runs an assertion before it posts a rejection, and its
        // script's texts name no command.
        data["signed_origin"] = json!(true);
    }
    let x402_intent = match &entry.kind {
        ApprovalKind::X402Payment { intent_digest, .. } => Some(hex::encode(intent_digest)),
        _ => None,
    };
    let intent_view = intent.map(IntentView::new);
    let (mode, control, business_id) = match &state.mode {
        Mode::Inbox(context) => {
            let (control, id) = context.revocation_control(nonce);
            (ConsentPageMode::Inbox, control, id)
        }
        Mode::OneShot { business_id, .. } => (
            ConsentPageMode::OneShot,
            RevocationControl::Absent,
            business_id.clone(),
        ),
    };
    let reference_text = match control {
        RevocationControl::Revoked => return Ok(blocked()),
        RevocationControl::Unreadable
            if crate::decision::needs_durable_consent(&state.context, &entry.kind) =>
        {
            Some("could not be read")
        }
        _ => business_id.as_deref(),
    };
    let page = render_presence_consent_page(
        &view,
        &state.context,
        &data,
        x402_intent.as_deref(),
        intent_view.as_ref(),
        reference_text,
        mode,
        &state.identity,
    );
    let page = if control == RevocationControl::Offered {
        with_revocation_control(&page, &data)
    } else {
        page
    };
    Ok(Html(page).into_response())
}

async fn signed_revoke<G: ConsentSessionGate>(
    State((state, context)): State<(Arc<PresenceState<G>>, Arc<DecisionContext>)>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    signed_action(
        &state,
        &context,
        &headers,
        nonce,
        &body,
        PresenceApprovalAuthority::admit_exclusive,
        |nonce| Decision::Revoke { nonce },
    )
}

/// Rejects or revokes `nonce` after a fresh assertion on the signed-origin inbox.
///
/// The guard is taken after the cookie and CSRF checks and before the challenge
/// is consumed, so a busy policy-state lock leaves the challenge and the
/// counter unchanged. The request holds that one guard until the decision
/// returns. A revocation takes it exclusively, because its durable write needs
/// the lock.
fn signed_action<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    context: &DecisionContext,
    headers: &HeaderMap,
    nonce: String,
    body: &[u8],
    admit: fn(&PresenceApprovalAuthority) -> Result<PolicyAdmission, WalletError>,
    decision: impl FnOnce(String) -> Decision,
) -> Response {
    #[allow(
        clippy::result_large_err,
        reason = "the Err variant is the ready-to-return axum Response for the refusal"
    )]
    let take = || admit(&state.authority).map_err(|error| state.error_response(&error));
    let (session, admission) = match state.auth.admitted_mutation(headers, &nonce, &take) {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let result = (|| {
        let (presence, _) = verified_presence(state, &session, &nonce, body, &admission)?;
        state.discard(&nonce);
        Ok(state.outcome_response(apply_admitted_decision(
            context,
            decision(nonce),
            RequestIdentity::SignedOrigin(presence),
            admission,
        )))
    })();
    match result {
        Ok(response) => response,
        Err(error) => state.error_response(&error),
    }
}

async fn revoke_script<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
) -> Response {
    session_script(&state, &headers, crate::web::REVOKE_JS)
}

async fn revoke_style<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
) -> Response {
    session_asset(
        &*state.auth,
        &headers,
        "text/css; charset=utf-8",
        crate::web::REVOKE_CSS,
    )
}

/// Verifies the stored consent of `nonce` against the current signed policy.
///
/// `key` is the result of [`PresenceState::reshow_key`].
fn verified_consent_state<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    store: &PendingApprovalStore,
    current: &CurrentPresencePolicy,
    nonce: &str,
    key: Option<&[u8]>,
    admission: &PolicyAdmission,
    intent: Option<&ClassicIntent>,
) -> Result<ConsentState, WalletError> {
    let entry = store
        .get(nonce)
        .ok_or_else(|| failure(Failure::PresenceChanged))?;
    if entry.process_uid
        != process_uid_for_attestation().map_err(|_| failure(Failure::PresenceUnavailable))?
    {
        return Err(failure(Failure::PresenceInvalid));
    }
    match &entry.kind {
        ApprovalKind::TrustlineClawbackOptIn { .. } => {
            // Without a key the entry became an attested opt-in after the first
            // snapshot, so the page is stale.
            let key: &[u8; 32] = key
                .ok_or_else(|| failure(Failure::PresenceChanged))?
                .try_into()
                .map_err(|_| failure(Failure::PresenceInvalid))?;
            // The page shows this entry's receipt, so another valid opt-in for
            // the same asset does not count here.
            if !store.verify_protected_opt_in_entry_admitted(
                nonce,
                key,
                &state.context.binding(),
                current.policy(),
                now_ms()?,
                admission,
            )? {
                return Err(failure(Failure::PresenceInvalid));
            }
        }
        _ => {
            crate::decision::verified_consent(
                &state.context,
                store,
                current,
                nonce,
                admission,
                intent,
            )?;
        }
    }
    Ok(ConsentState::settled(entry.attestation_for_agent()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceChallengeRequest {
    consent_view_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceAssertionRequest {
    request_id: String,
    credential_id_b64url: String,
    authenticator_data_b64url: String,
    client_data_json_b64url: String,
    signature_der_b64url: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceCancelRequest {
    reason: PresenceCancelReason,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PresenceCancelReason {
    OperatorCancel,
    AuthenticatorCanceled,
    BrowserUnavailable,
}

async fn challenge<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = state.auth.authorize_mutation(&headers, &nonce) {
        return response;
    }
    let result = (|| {
        let session = session_again(state.auth.as_ref(), &headers)?;
        let request: PresenceChallengeRequest =
            serde_json::from_slice(&body).map_err(|_| failure(Failure::PresenceChanged))?;
        let (store, current, intent) = state.snapshot(&nonce, None)?;
        let entry = live_entry(&store, &nonce)?;
        if let Mode::Inbox(context) = &state.mode {
            // Refuses before the passkey prompt what the approve would refuse, such
            // as a revoked record of a published kind. A signed origin then takes
            // no rejection either, and the page of a blocked request offers none.
            crate::decision::precheck_consent(context, &entry)?;
        }
        let view_digest = hex::encode(presence_intent_consent_view_digest(
            &entry,
            &state.context.binding(),
            current.policy(),
            intent.as_ref(),
        )?);
        if request.consent_view_digest != view_digest {
            return Err(failure(Failure::PresenceChanged));
        }
        let now = now_ms()?;
        let instant = Instant::now();
        let pending = match &state.site {
            Site::Loopback => issue_intent_presence(
                &entry,
                &state.context.binding(),
                current.policy(),
                PresenceListener::Loopback(&state.origin),
                intent.as_ref(),
                now,
                instant,
            )?,
            Site::Signed(listener) => {
                let pending = issue_intent_presence(
                    &entry,
                    &state.context.binding(),
                    current.policy(),
                    PresenceListener::SignedOrigin(listener),
                    intent.as_ref(),
                    now,
                    instant,
                )?;
                // The captured policy may sign another origin than this listener
                // serves, and an assertion for that origin could never verify
                // here.
                if pending.expected_origin() != state.origin {
                    return Err(failure(Failure::ListenerPolicyStale));
                }
                pending
            }
        };
        drop(store);
        let options = pending.options();
        let mut challenges = state
            .challenges
            .lock()
            .map_err(|_| failure(Failure::PresenceUnavailable))?;
        challenges.retain(|_, challenge| challenge.pending.is_live(now, instant));
        let key = (state.auth.session_key(&session), nonce);
        if challenges.len() >= MAX_OUTSTANDING_CHALLENGES && !challenges.contains_key(&key) {
            return Err(failure(Failure::PresenceUnavailable));
        }
        challenges.insert(
            key,
            Challenge {
                pending,
                view_digest,
            },
        );
        Ok(options)
    })();
    match result {
        Ok(options) => Json(options).into_response(),
        Err(error) => state.error_response(&error),
    }
}

/// Verifies the assertion in `body` and returns it with the view digest of its
/// challenge.
///
/// The challenge is removed before the assertion is checked, so a failed
/// attempt cannot be repeated against it. A body that does not name the
/// outstanding challenge of this session and entry leaves that challenge in
/// place.
fn verified_presence<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    session: &G::Session,
    nonce: &str,
    body: &[u8],
    admission: &PolicyAdmission,
) -> Result<(VerifiedPresence, String), WalletError> {
    let request: PresenceAssertionRequest =
        serde_json::from_slice(body).map_err(|_| failure(Failure::PresenceInvalid))?;
    let challenge = {
        let mut challenges = state
            .challenges
            .lock()
            .map_err(|_| failure(Failure::PresenceUnavailable))?;
        let key = (state.auth.session_key(session), nonce.to_owned());
        let now = now_ms()?;
        let instant = Instant::now();
        challenges.retain(|candidate, challenge| {
            candidate == &key || challenge.pending.is_live(now, instant)
        });
        if challenges
            .get(&key)
            .is_none_or(|challenge| challenge.pending.request_id() != request.request_id)
        {
            return Err(failure(Failure::PresenceConsumed));
        }
        challenges
            .remove(&key)
            .ok_or_else(|| failure(Failure::PresenceConsumed))?
    };
    let assertion = PresenceAssertionWire {
        credential_id_b64url: request.credential_id_b64url,
        authenticator_data_b64url: request.authenticator_data_b64url,
        client_data_json_b64url: request.client_data_json_b64url,
        signature_der_b64url: request.signature_der_b64url,
    }
    .decode()?;
    let presence = verify_presence(challenge.pending, assertion, now_ms()?, Instant::now())?;
    state.auth.verified_admitted(&presence, admission)?;
    Ok((presence, challenge.view_digest))
}

/// Verifies a consent assertion and approves the entry, or completes the
/// ceremony.
///
/// The guard is taken after the cookie and CSRF checks, before the challenge is
/// consumed and the counter recorded. When the policy-state lock is busy at that
/// point, the same body can therefore be sent again while the challenge lasts.
/// After a lock that is busy later, a retry needs a new challenge. When the entry
/// is already attested, the same body retries its durable consent instead
/// ([`PresenceState::recover_consumed`]). The request reads the policy only
/// through the guard.
///
/// The locks are taken in this order: policy-state lock, challenge map,
/// credential store, pending store. The durable consent of an inbox approve
/// commits after the pending store and the guard are released.
async fn assertion<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    #[allow(
        clippy::result_large_err,
        reason = "the Err variant is the ready-to-return axum Response for the refusal"
    )]
    let take = || {
        state
            .authority
            .admit()
            .map_err(|error| state.error_response(&error))
    };
    let (session, admission) = match state.auth.admitted_mutation(&headers, &nonce, &take) {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    if matches!(state.site, Site::Signed(_)) && !state.mode.serves(&nonce) {
        return state.error_response(&failure(Failure::PresenceChanged));
    }
    let result = (|| {
        let (presence, view_digest) =
            match verified_presence(&state, &session, &nonce, &body, &admission) {
                Ok(verified) => verified,
                Err(error) => return Err(state.recover_consumed(&nonce, admission, error)),
            };
        let (store, current, intent) = state.snapshot(&nonce, Some(&admission))?;
        let entry = live_entry(&store, &nonce)?;
        if hex::encode(presence_intent_consent_view_digest(
            &entry,
            &state.context.binding(),
            current.policy(),
            intent.as_ref(),
        )?) != view_digest
        {
            return Err(failure(Failure::PresenceChanged));
        }
        drop(store);
        match &state.mode {
            Mode::Inbox(context) => Ok(state.outcome_response(apply_admitted_decision(
                context,
                Decision::Approve {
                    nonce,
                    shown_view_digest: Some(approval_view_digest(
                        &entry,
                        &state.context.binding(),
                    )?),
                },
                match state.site {
                    Site::Loopback => RequestIdentity::Presence(presence),
                    Site::Signed(_) => RequestIdentity::SignedOrigin(presence),
                },
                admission,
            ))),
            Mode::OneShot { completion, .. } => {
                let request_id = presence.request_id().to_owned();
                completion
                    .lock()
                    .map_err(|_| failure(Failure::PresenceUnavailable))?
                    .take()
                    .ok_or_else(|| failure(Failure::PresenceConsumed))?
                    .send(Ok(presence))
                    .map_err(|_| failure(Failure::PresenceUnavailable))?;
                Ok(
                    Json(json!({"status": "presence_verified", "request_id": request_id}))
                        .into_response(),
                )
            }
        }
    })();
    match result {
        Ok(response) => response,
        Err(error) => state.error_response(&error),
    }
}

/// Drops this session's challenge for the entry.
///
/// A ceremony ends with the refusal of the given reason, or as expired when its
/// challenge or entry has expired. In the inbox the entry stays pending. A
/// cancellation never counts as presence.
async fn cancel<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = state.auth.authorize_mutation(&headers, &nonce) {
        return response;
    }
    let result = (|| {
        if !state.mode.serves(&nonce) {
            return Err(failure(Failure::PresenceChanged));
        }
        let request: PresenceCancelRequest =
            serde_json::from_slice(&body).map_err(|_| failure(Failure::PresenceInvalid))?;
        let session = session_again(state.auth.as_ref(), &headers)?;
        let now = now_ms()?;
        let challenge_expired = state
            .challenges
            .lock()
            .map_err(|_| failure(Failure::PresenceUnavailable))?
            .remove(&(state.auth.session_key(&session), nonce.clone()))
            .is_some_and(|challenge| !challenge.pending.is_live(now, Instant::now()));
        let (reason, status) = match request.reason {
            PresenceCancelReason::BrowserUnavailable => {
                (Failure::PresenceBrowserRequired, "browser_unavailable")
            }
            PresenceCancelReason::OperatorCancel | PresenceCancelReason::AuthenticatorCanceled => {
                (Failure::PresenceCanceled, "canceled")
            }
        };
        let Mode::OneShot {
            expires_at,
            completion,
            ..
        } = &state.mode
        else {
            return Ok(Json(json!({"status": status})).into_response());
        };
        let expired = challenge_expired || now >= *expires_at;
        if let Some(sender) = completion
            .lock()
            .map_err(|_| failure(Failure::PresenceUnavailable))?
            .take()
        {
            let completed = if expired {
                Failure::PresenceExpired
            } else {
                reason
            };
            let _ = sender.send(Err(failure(completed)));
        }
        if expired {
            return Err(failure(Failure::PresenceExpired));
        }
        Ok(Json(json!({"status": status})).into_response())
    })();
    match result {
        Ok(response) => response,
        Err(error) => state.error_response(&error),
    }
}

/// Rejects an entry on the signed-origin inbox; the entry stays pending without a
/// verified assertion.
async fn signed_reject<G: ConsentSessionGate>(
    State((state, context)): State<(Arc<PresenceState<G>>, Arc<DecisionContext>)>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    signed_action(
        &state,
        &context,
        &headers,
        nonce,
        &body,
        PresenceApprovalAuthority::admit,
        |nonce| Decision::Reject { nonce },
    )
}

/// Refuses an approve without an assertion, which a ceremony never accepts.
async fn stale_approve(
    State(state): State<Arc<PresenceState>>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    if let Err(response) = authorize_mutation(&state.auth, &headers, &nonce) {
        return response;
    }
    state.error_response(&failure(Failure::PresenceRequired))
}

fn session_script<G: ConsentSessionGate>(
    state: &PresenceState<G>,
    headers: &HeaderMap,
    source: &'static [u8],
) -> Response {
    session_asset(
        &*state.auth,
        headers,
        "application/javascript; charset=utf-8",
        source,
    )
}

/// Serves `source` to a request with a live session.
pub(crate) fn session_asset<G: ConsentSessionGate>(
    gate: &G,
    headers: &HeaderMap,
    content_type: &'static str,
    source: &'static [u8],
) -> Response {
    if let Err(response) = gate.session(headers) {
        return response;
    }
    ([(header::CONTENT_TYPE, content_type)], source).into_response()
}

async fn script<G: ConsentSessionGate>(
    State(state): State<Arc<PresenceState<G>>>,
    headers: HeaderMap,
) -> Response {
    session_script(&state, &headers, include_bytes!("web/presence.js"))
}

async fn app_shared_script(
    State(state): State<Arc<PresenceState>>,
    headers: HeaderMap,
) -> Response {
    session_script(&state, &headers, crate::web::APP_SHARED_JS)
}

async fn app_script(State(state): State<Arc<PresenceState>>, headers: HeaderMap) -> Response {
    session_script(&state, &headers, crate::web::APP_JS)
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod test_support;
#[cfg(test)]
mod tests;
