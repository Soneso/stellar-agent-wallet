//! The approve/reject decision seam.
//!
//! [`apply_decision`] is the entry point for HTTP action handlers. The HTTP
//! layer authenticates the session and checks CSRF and session proof.
//! Approve resolves the requester and rechecks remote authorization before
//! consent admission, then validates the entry's binding to that identity.
//!
//! # Concurrency model
//!
//! The server never holds a resident
//! [`PendingApprovalStore`].
//! Every call here opens the store via [`open_with_retry`], performs the one
//! action, and lets the store drop (releasing the advisory file lock) before
//! returning. Lock contention that survives the bounded retry surfaces as
//! [`Outcome::Busy`] rather than an error or a panic.
//!
//! # Audit rows
//!
//! An approve or a reject takes effect only after its row is durable. The row
//! is written first, through the sink that [`DecisionContext::row_sink`]
//! returns for this decision: the log's keyed writer, or the log's outbox while
//! a draining process holds the log. A refused sink, a refused row, or a
//! poisoned writer mutex answers [`Outcome::Unavailable`] with the store
//! unchanged. Both decisions finish the sink's waits first and then check the
//! authorization, the entry's origin or presence, and a durable revocation, so
//! nothing revoked during a wait decides. A refused decision owes no row: its
//! prepared sink writes and anchors nothing.
//!
//! A revocation takes effect before its row, because it only takes authority
//! away. Its row goes through the same sink, and a row that neither the log nor
//! the outbox takes answers a failure that states the committed revocation.
//!
//! The decision releases its sink before a durable consent
//! completes and before it answers, so the log is free between decisions.
//!
//! # Remote authorization
//!
//! A [`RequestIdentity::Remote`] decision reads the profile's current
//! remote-approval authorization from disk through its
//! [`RemoteApprovalAuthority`]: once when the request is resolved, and again
//! once the audit row is prepared, before the row is written. A credential
//! removed while the keyring or the audit log waits therefore neither approves
//! nor rejects. A credential the current files do not admit answers
//! [`Outcome::Unauthorized`] with the store unchanged and no row.
//!
//! # Protected consent
//!
//! Protected consent needs a verified WebAuthn assertion from an approval
//! credential in the owner-signed policy, which neither a local session nor
//! a remote listener's allowlist supplies. After requester authentication,
//! an ordinary remote approve on a protected profile refuses with
//! `approval.presence_remote_unsupported`. A local approve without verified
//! presence refuses with `approval.presence_required` before opening the
//! store. Both answer [`Outcome::PresenceRefused`] with the store unchanged.
//! A loopback reject needs no presence.
//!
//! The listener of an owner-signed approval origin decides as
//! [`RequestIdentity::SignedOrigin`]. Its approve carries verified presence
//! as authorization, attributed to [`Surface::ServeRemote`] with a mainnet
//! passkey approver. Its reject carries verified presence for the same entry.
//! The entry binding is the
//! process UID, as for the local inbox.
//!
//! A protected payment, claim, trustline or x402 approval also needs durable
//! consent, which the context's [`ConsentRecording`] completes. A context
//! without one refuses such an approve with [`Outcome::Unavailable`] before
//! any row. A protected approve takes the shared policy guard before the
//! pending store. After the attestation persists, it releases the audit
//! sink and verifies the stored proof under that guard. It then
//! releases the pending store and the guard before it calls
//! [`ConsentRecording::complete`]. It reports
//! [`Outcome::Attested`] only after that succeeds. A failed completion keeps
//! the attested entry and answers [`Outcome::Unavailable`], or the busy refusal
//! `approval.presence_policy_busy` while another request holds a lock. An approve
//! that finds the entry attested, before or after its keyring wait,
//! completes the consent the same way before its existing answer. Other
//! kinds never complete durable consent. Standard profiles use its read-only
//! origin probe for value entries before ordinary consent or an answer that
//! shows it.
//! Protected value decisions check durable revocation after keyring and writer
//! waits, before the attestation row, including for unpublished kinds.
//!
//! For a kind the recording publishes, the approve reacquires the record's
//! evidence reservation through [`ConsentRecording::precheck`] before the
//! row and attaches it to a queued row. It attests through the strict
//! attester, which stores a publication handoff. Every completion verifies
//! that handoff under the guard and passes it to
//! [`ConsentRecording::complete`] in [`VerifiedConsent`].
//!
//! # What the page showed
//!
//! An approve attests only the terms its page rendered. Every approval page
//! carries the [`stellar_agent_core::approval::approval_view_digest`] of the
//! entry it renders, and [`Decision::Approve`] carries the digest the request
//! returned. After the entry is validated, the approve compares that digest with the digest of
//! the entry it holds and refuses with `approval.presence_changed`
//! ([`consent_changed`]) when the request named none or another one. The
//! approve releases the store while the attestation key loads, and repeats the
//! validation and the comparison on the entry it reads after that wait. A
//! reject attests nothing and carries no digest.

use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(test, feature = "test-helpers"))]
use std::sync::Mutex;

use crate::templates::ConsentState;
#[cfg(any(test, feature = "test-helpers"))]
use stellar_agent_core::approval::approval_view_digest;
use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::presence::PresenceReceipt;
use stellar_agent_core::approval::presence_policy::PolicyAdmission;
use stellar_agent_core::approval::witness::{
    ApprovalExpectation, ApprovalWitness, ApprovedKind, verify_approval_admitted,
};
use stellar_agent_core::approval::{
    ApprovalKind, ApprovalSummaryView, ApproverIdentity, AttestedApprover, ConsentAudit,
    ConsentAuthorization, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, OperatorRowSink,
    OperatorRowSinkSource, PROTECTED_ATTESTATION_VERSION, PROTECTED_INTENT_ATTESTATION_VERSION,
    PendingApproval, PendingApprovalStore, PendingApprovalView, PreparedConsentAudit,
    RemoteApprovalAuthority, Surface, VerifiedConsentPublication,
    attest::attest_and_persist_with_row, attest::record_error, attest_and_persist,
    check_shown_terms, decode_sha256_hex, load_and_validate_entry, load_attestation_key,
    open_with_retry, process_uid_for_attestation, reload_shown_entry, store_busy_or,
    verify_consent_publication,
};
use stellar_agent_core::audit_log::EvidenceReservation;
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::owner_key::OwnerKeyContext;
use stellar_agent_core::profile::schema::KeyringEntryRef;
use stellar_agent_core::timefmt;

/// TTL applied to a `Rejected` tombstone written by the approval-inbox server.
///
/// One hour: long enough that a re-issued or replayed nonce resolves to the
/// tombstone (idempotent reject) rather than reappearing as pending, short
/// enough to be swept by the normal expiry/gc path.
pub const REJECT_TOMBSTONE_TTL_MS: u64 = 3_600_000;

/// The authenticated identity behind a decision, supplied by the HTTP layer
/// that already performed authentication.
///
/// This type identifies the requester and carries any verified presence.
/// [`apply_decision`] rechecks ordinary remote authorization before consent
/// admission without repeating the HTTP session and CSRF checks.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "the mainnet arm owns its single-use sealed proof"
)]
#[non_exhaustive]
pub enum RequestIdentity {
    /// Verified consent from the owner-signed protected policy.
    Presence(stellar_agent_core::approval::VerifiedPresence),
    /// Verified consent from the owner-signed protected policy, at the listener
    /// of its signed approval origin. The decision is attributed to
    /// [`Surface::ServeRemote`] with a mainnet passkey approver; the entry
    /// binding is `ApproverIdentity::OsUid(process_uid_for_attestation())`.
    /// A reject requires the presence to name the rejected entry.
    SignedOrigin(stellar_agent_core::approval::VerifiedPresence),
    /// The loopback approval-inbox server: derive
    /// `ApproverIdentity::OsUid(process_uid_for_attestation())` internally.
    /// The remote-approval allowlist is never consulted, and the attestation
    /// names [`AttestedApprover::Local`].
    Local,
    /// A passkey-authenticated identity from the remote-approval HTTP
    /// surface, already verified by the caller (see
    /// `ApproverIdentity::from_verified_passkey_assertion`), plus where the
    /// profile's current authorization lives.
    ///
    /// The identity must be an `ApproverIdentity::PasskeyCredential`; any
    /// other identity answers [`Outcome::Unauthorized`]. The attestation
    /// names [`AttestedApprover::Remote`] with its credential ID.
    Remote {
        /// The verified `PasskeyCredential` identity.
        identity: ApproverIdentity,
        /// The serving profile's remote-approval authority, read again at
        /// every check.
        authority: Arc<RemoteApprovalAuthority>,
        /// The chain the listener serves.
        chain: Caip2,
        /// The relying-party ID the listener verifies assertions for.
        rp_id: String,
    },
}

/// A single operator decision on one pending approval.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Decision {
    /// Approve (attest / record consent) the approval with this nonce.
    Approve {
        /// The approval nonce from the URL path.
        nonce: String,
        /// The [`stellar_agent_core::approval::approval_view_digest`] the
        /// approving page rendered, as its request returned it; `None` when
        /// the request carried none or a malformed one (see
        /// [`shown_view_digest`]). The approve refuses unless it is the digest of the entry being attested.
        shown_view_digest: Option<[u8; 32]>,
    },
    /// Reject the approval with this nonce (write a tombstone).
    Reject {
        /// The approval nonce from the URL path.
        nonce: String,
    },
    /// Revoke the existing durable approval selected by this nonce.
    Revoke {
        /// The approval nonce from the URL path.
        nonce: String,
    },
}

/// A secret-free projection of an authenticated durable approval.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RevocationView {
    /// The displayed state; revocation takes precedence over expiry.
    pub state: String,
    /// Whether the applicable exclusive window has ended.
    pub expired: bool,
    /// The exclusive waiting boundary.
    pub waiting_expires_at_ms: u64,
    /// The exclusive execution boundary, when consent exists.
    pub execution_expires_at_ms: Option<u64>,
    /// The immutable consent time.
    pub consent_at_ms: Option<u64>,
    /// The revocation time, when revoked.
    pub revoked_at_ms: Option<u64>,
    /// The durable record's closure time, when closed.
    pub closed_at_ms: Option<u64>,
    /// `"queued"` when this request revoked the record and its audit row waits
    /// in the audit outbox. Absent after a direct write and in a view that
    /// wrote no row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_row: Option<&'static str>,
}

impl RevocationView {
    /// Whether an eligible inbox entry can change this durable record: a live,
    /// unconsented, pending record. A record the inbox admitted on this test
    /// is still revoked when its waiting expiry passes before the adapter
    /// reads it again.
    #[must_use]
    pub fn permits_inbox_revocation(&self) -> bool {
        self.state == "pending"
            && !self.expired
            && self.consent_at_ms.is_none()
            && self.closed_at_ms.is_none()
    }

    /// Whether the view shows a revoked, expired or closed record. The inbox
    /// returns such a view without another write. The owner's revocation
    /// decides on the stored record instead: it revokes a pending record at
    /// any time and a consumed record inside its window, and returns the view
    /// without a write for a revoked record and a consumed one whose window
    /// ended.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.state == "revoked" || self.expired || self.closed_at_ms.is_some()
    }
}

/// A surface refusal with no consent material or underlying storage diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationFailure {
    /// The mapped error code.
    pub code: String,
    /// A secret-free diagnostic. After an audit failure it states that the
    /// record is revoked and names the cause.
    pub message: String,
}

/// Access to authenticated durable approvals, supplied by the serving binary.
pub trait RevocationAccess: Send + Sync {
    /// Reads an existing record through its nonce.
    ///
    /// # Errors
    /// Returns a mapped lookup refusal, including `approval.not_found`.
    fn lookup(&self, nonce: &str) -> Result<RevocationView, RevocationFailure>;

    /// Revokes an existing record and appends its surface audit row.
    ///
    /// # Errors
    /// Returns a mapped facade refusal, or the code of an audit failure with a
    /// message stating that the record is revoked.
    fn revoke(
        &self,
        nonce: &str,
        origin: Surface,
        attribution: Option<&str>,
    ) -> Result<RevocationView, RevocationFailure>;

    /// [`Self::revoke`] for a request that holds `lock`, the exclusive
    /// policy-state guard. An adapter whose write takes that lock writes
    /// under `lock` instead. The default suits an adapter that takes no
    /// policy-state lock.
    ///
    /// # Errors
    /// As [`Self::revoke`].
    fn revoke_held(
        &self,
        nonce: &str,
        origin: Surface,
        attribution: Option<&str>,
        lock: &stellar_agent_core::policy::state_lock::WindowStoreLock,
    ) -> Result<RevocationView, RevocationFailure> {
        let _ = lock;
        self.revoke(nonce, origin, attribution)
    }
}

/// Where the consent audit row of a completed inbox consent went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentRowSource {
    /// The approve that attested the entry wrote the row to the audit log or
    /// to its outbox. The publication handoff names a queued row.
    Written,
    /// The entry was attested before this request, which writes no row.
    Recovered,
}

/// The stored consent of an attested value entry, verified under the policy
/// guard of the request while it held the pending store.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedConsent {
    /// The witness of the verified attestation.
    pub witness: ApprovalWitness,
    /// The stored attestation bytes.
    pub attestation: [u8; 32],
    /// The stored presence receipt.
    pub receipt: PresenceReceipt,
    /// The entry's signed process identifier.
    pub process_uid: String,
    /// The entry's verified publication handoff. It is present exactly when
    /// the recording publishes the entry's kind.
    pub publication: Option<VerifiedConsentPublication>,
}

/// Durable consent of protected value approvals, supplied by the serving binary.
///
/// A protected payment, claim, trustline or x402 approval answers as approved
/// only after [`Self::complete`] succeeds.
pub trait ConsentRecording: Send + Sync {
    /// Reads authenticated durable origin without reserving or recording evidence.
    ///
    /// # Errors
    /// Integrity and unavailable inspection refuse; only authenticated absence is false.
    fn has_protected_origin(&self, nonce: &str) -> Result<bool, WalletError>;
    /// Reads durable revocation before attestation, without reserving evidence.
    /// Authenticated absence leaves the existing compatibility path unchanged.
    ///
    /// # Errors
    /// Revoked records and unavailable or corrupt durable state refuse.
    fn check_revocation(&self, nonce: &str) -> Result<(), WalletError>;
    /// Checks that a durable record names this value entry before presence,
    /// and for a published kind again before the row and before
    /// [`Self::complete`], there through [`Self::precheck_completion`]. For a
    /// kind the recording publishes, it also reacquires the record's consent
    /// evidence reservation and returns it, for a consent row that is queued.
    /// The caller holds the inbox;
    /// implementations inspect state without taking the window lock.
    ///
    /// # Errors
    /// Returns `approval.not_found` without a record, the store refusal, and
    /// for a published kind the scope readiness, evidence and capacity
    /// refusals.
    fn precheck(&self, entry: &PendingApproval)
    -> Result<Option<EvidenceReservation>, WalletError>;

    /// Checks a published entry before [`Self::complete`]: [`Self::precheck`]
    /// while its durable record holds no consent, and nothing more once the
    /// record holds it, since the commit is already durable. The default runs
    /// [`Self::precheck`].
    ///
    /// # Errors
    /// The refusals of [`Self::precheck`].
    fn precheck_completion(&self, entry: &PendingApproval) -> Result<(), WalletError> {
        self.precheck(entry).map(drop)
    }

    /// Whether consent to `kind` is published with its verified delivery.
    /// Such a consent uses the strict attester, and [`Self::complete`]
    /// receives its verified publication handoff.
    fn publishes(&self, kind: ApprovedKind) -> bool;

    /// Records `consent` in the durable record that names its nonce. The
    /// request holds neither the pending store nor the policy guard, so the
    /// implementation may take the window lock.
    ///
    /// # Errors
    /// Returns the refusal of the durable read or commit.
    fn complete(&self, consent: VerifiedConsent, row: ConsentRowSource) -> Result<(), WalletError>;
}

/// Authenticated intent lookup supplied by the serving binary.
pub trait IntentLookup: Send + Sync {
    /// Reads the nonce's durable approval and operation under the current policy.
    /// The caller holds no inbox lock. Missing canonical records must refuse.
    ///
    /// # Errors
    /// Returns the typed refusal of the authenticated lookup.
    fn lookup(
        &self,
        nonce: &str,
        current: &stellar_agent_core::approval::CurrentPresencePolicy,
    ) -> Result<Option<stellar_agent_core::approval::ClassicIntent>, WalletError>;
}

/// Whether consent to `kind` needs a durable record under `context`:
/// a protected payment, claim, trustline or x402 approval.
pub(crate) fn needs_durable_consent(
    context: &stellar_agent_core::approval::ApprovalContext,
    kind: &ApprovalKind,
) -> bool {
    context.requirements().is_protected() && approved_kind(kind).is_some()
}

/// The durable record kind of a value approval kind.
fn approved_kind(kind: &ApprovalKind) -> Option<ApprovedKind> {
    match kind {
        ApprovalKind::PaymentSimulated { .. } => Some(ApprovedKind::Payment),
        ApprovalKind::ClaimSimulated { .. } => Some(ApprovedKind::Claim),
        ApprovalKind::TrustlineSimulated { .. } => Some(ApprovedKind::Trustline),
        ApprovalKind::X402Payment { .. } => Some(ApprovedKind::X402Payment),
        _ => None,
    }
}

/// Whether retained entry metadata requires protected consent handling.
/// These markers deny ordinary consent and floor-based collection; they do
/// not authenticate the entry or authorize an approval.
#[must_use]
pub fn has_protected_consent_evidence(entry: &PendingApproval) -> bool {
    matches!(
        entry.attestation_version,
        PROTECTED_ATTESTATION_VERSION | PROTECTED_INTENT_ATTESTATION_VERSION
    ) || entry.mainnet_presence.is_some()
        || entry.consent_publication.is_some()
        || matches!(
            entry.attested_approver,
            Some(AttestedApprover::MainnetPasskey { .. })
        )
        || entry.subject_kind == stellar_agent_core::approval::subject::SubjectKind::IntentDigest
}

/// Refuses ordinary consent when retained evidence requires protected handling.
/// Evidence is a denial signal, never authority to approve.
/// On a standard context it also reads the stored profile and refuses with
/// `approval.presence_required` once that file selects protection. Without a
/// stored file the context decides.
///
/// # Errors
/// Refuses scope disagreement, stored or retained protection, an unreadable or
/// invalid stored profile, and unavailable origin inspection.
pub fn check_consent_origin(
    context: &stellar_agent_core::approval::ApprovalContext,
    store: &PendingApprovalStore,
    entry: &PendingApproval,
    recording: Option<&dyn ConsentRecording>,
) -> Result<(), WalletError> {
    context.check_binding()?;
    let unavailable =
        || WalletError::Approval(stellar_agent_core::ApprovalFailure::PresencePolicyUnavailable);
    let origin = store
        .recovery_requirements(&entry.approval_nonce)
        .map_err(|error| stellar_agent_core::approval::attest::record_error(&error))?;
    let durable = if !context.requirements().is_protected() && approved_kind(&entry.kind).is_some()
    {
        recording
            .ok_or_else(unavailable)?
            .has_protected_origin(&entry.approval_nonce)?
    } else {
        false
    };
    if origin.is_some_and(|scope| scope != context.requirements())
        || (!context.requirements().is_protected()
            && (durable || has_protected_consent_evidence(entry)))
    {
        return Err(unavailable());
    }
    if !context.requirements().is_protected() {
        let stored = stellar_agent_core::profile::loader::default_profile_dir()
            .map_err(stellar_agent_core::profile::loader::ProfileLoadError::NoStateDir)
            .and_then(|dir| {
                stellar_agent_core::profile::loader::read_stored_protections_on_disk(
                    &context.profile_name,
                    &dir,
                )
            })
            .map_err(|error| WalletError::Validation(error.to_validation_error()))?;
        if stored.is_some_and(stellar_agent_core::profile::ProtectionRequirements::is_protected) {
            return Err(WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceRequired,
            ));
        }
    }
    Ok(())
}

/// Whether the context's recording publishes consent to `kind`.
fn publishes_consent(ctx: &DecisionContext, kind: &ApprovalKind) -> bool {
    needs_durable_consent(&ctx.context, kind)
        && ctx
            .consent
            .as_ref()
            .zip(approved_kind(kind))
            .is_some_and(|(recording, kind)| recording.publishes(kind))
}

/// Checks the inbox's durable prerequisite without taking a window lock.
/// Returns the evidence reservation of a published kind.
pub(crate) fn precheck_consent(
    ctx: &DecisionContext,
    entry: &PendingApproval,
) -> Result<Option<EvidenceReservation>, WalletError> {
    if !needs_durable_consent(&ctx.context, &entry.kind) {
        return Ok(None);
    }
    ctx.consent
        .as_ref()
        .ok_or(WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresenceUnavailable,
        ))?
        .precheck(entry)
}

/// Rechecks revocation for every protected durable kind, including unpublished
/// consent. The browser decision and `approve --id` run it once the audit row
/// is prepared.
///
/// # Errors
/// The revocation or the read refusal of [`ConsentRecording::check_revocation`],
/// and `approval.presence_unavailable` for such a kind without a recording.
pub fn check_consent_revocation(
    context: &stellar_agent_core::approval::ApprovalContext,
    entry: &PendingApproval,
    recording: Option<&dyn ConsentRecording>,
) -> Result<(), WalletError> {
    if needs_durable_consent(context, &entry.kind) {
        recording
            .ok_or(WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceUnavailable,
            ))?
            .check_revocation(&entry.approval_nonce)?;
    }
    Ok(())
}

/// Verifies the stored attestation of the value entry `nonce` in `store`
/// under `admission`, which the request took before the store. The check
/// takes no lock of its own.
///
/// # Errors
/// `approval.presence_invalid` for an entry without a decodable stored
/// attestation and receipt or of another kind, and the refusals of
/// [`verify_approval_admitted`].
pub(crate) fn verified_consent(
    context: &stellar_agent_core::approval::ApprovalContext,
    store: &PendingApprovalStore,
    current: &stellar_agent_core::approval::CurrentPresencePolicy,
    nonce: &str,
    admission: &PolicyAdmission,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
) -> Result<VerifiedConsent, WalletError> {
    let invalid = || WalletError::Approval(stellar_agent_core::ApprovalFailure::PresenceInvalid);
    let entry = store.get(nonce).ok_or_else(invalid)?;
    let attestation = entry.decoded_attestation_blob().ok_or_else(invalid)?;
    let receipt = entry.mainnet_presence.clone().ok_or_else(invalid)?;
    let kind = approved_kind(&entry.kind).ok_or_else(invalid)?;
    let expected = ApprovalExpectation {
        kind,
        subject: stellar_agent_core::approval::presence_consent_subject(entry, &context.binding())?,
    };
    let now = timefmt::now_unix_ms().map_err(|_| {
        WalletError::Approval(stellar_agent_core::ApprovalFailure::PresenceUnavailable)
    })?;
    let witness = if let Some(intent) = intent {
        stellar_agent_core::approval::witness::verify_intent_consent_admitted(
            store,
            current.profile(),
            &context.profile_name,
            nonce,
            &attestation,
            intent,
            current.policy(),
            now,
            admission,
        )?
    } else {
        verify_approval_admitted(
            store,
            current.profile(),
            &context.profile_name,
            nonce,
            &attestation,
            &expected,
            current.policy(),
            now,
            admission,
        )?
    };
    Ok(VerifiedConsent {
        witness,
        attestation,
        receipt,
        process_uid: entry.process_uid.clone(),
        publication: None,
    })
}

/// Completes the durable consent of the attested value entry `nonce` before
/// it is shown as approved. It releases `store` for the context's intent
/// lookup, which opens the inbox itself, and reopens the inbox after it. It
/// verifies the stored proof under `admission`, as a consent to the looked-up
/// intent when there is one.
/// For a published kind it then runs [`ConsentRecording::precheck_completion`],
/// which for a consent not yet committed proves the scope ready and
/// reacquires the record's reservation, and verifies the entry's publication
/// handoff. It then releases `store` and `admission` in that order and calls
/// the context's [`ConsentRecording`].
///
/// # Errors
/// The refusals of [`verified_consent`], for a published kind those of
/// [`ConsentRecording::precheck_completion`], the attestation key's refusals and
/// `approval.attestation_invalid` for a missing, edited or foreign handoff,
/// `approval.presence_policy_busy` while another request holds the inbox,
/// `approval.presence_unavailable` on a context without a
/// [`ConsentRecording`], and the refusals of [`ConsentRecording::complete`].
pub(crate) fn complete_consent(
    ctx: &DecisionContext,
    store: PendingApprovalStore,
    current: &stellar_agent_core::approval::CurrentPresencePolicy,
    nonce: &str,
    admission: PolicyAdmission,
    row: ConsentRowSource,
) -> Result<(), WalletError> {
    drop(store);
    let intent = ctx.lookup_intent(nonce, current)?;
    let store = open_with_retry(
        &ctx.store_path,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|error| store_busy_or(&error, record_error))?;
    let consent = check_consent_origin(
        &ctx.context,
        &store,
        store.get(nonce).ok_or(WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresenceUnavailable,
        ))?,
        ctx.consent.as_deref(),
    )
    .and_then(|()| {
        verified_consent(
            &ctx.context,
            &store,
            current,
            nonce,
            &admission,
            intent.as_ref(),
        )
    })
    .and_then(|mut consent| {
        if let Some(entry) = store
            .get(nonce)
            .filter(|entry| publishes_consent(ctx, &entry.kind))
        {
            if let Some(recording) = &ctx.consent {
                recording.precheck_completion(entry)?;
            }
            let key = load_attestation_key(&ctx.attestation_key_entry_ref, &ctx.owner)?;
            consent.publication = Some(verify_consent_publication(
                entry,
                &key,
                &ctx.context.binding(),
            )?);
        }
        Ok(consent)
    });
    drop(store);
    drop(admission);
    let recording = ctx.consent.as_ref().ok_or(WalletError::Approval(
        stellar_agent_core::ApprovalFailure::PresenceUnavailable,
    ))?;
    recording.complete(consent?, row)
}

/// Whether `error` reports a lock another request holds, which only delays:
/// a new request can succeed.
#[must_use]
pub fn is_policy_busy(error: &WalletError) -> bool {
    matches!(
        error,
        WalletError::Approval(stellar_agent_core::ApprovalFailure::PresencePolicyBusy)
    )
}

/// [`complete_consent`] of an attested entry under the request's policy guard
/// `admission`, which a mainnet approve always holds. An entry whose kind
/// needs no durable consent is complete as it is.
///
/// A refused completion leaves the entry attested, so a repeated approve or
/// the stored page completes the consent.
///
/// # Errors
/// The busy refusal for a lock another request holds, and
/// [`Outcome::Unavailable`] for a missing guard and every other refusal of the
/// policy read or of [`complete_consent`].
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Outcome"
)]
fn complete_admitted(
    ctx: &DecisionContext,
    store: PendingApprovalStore,
    nonce: &str,
    admission: Option<PolicyAdmission>,
    row: ConsentRowSource,
) -> Result<(), Outcome> {
    if !store
        .get(nonce)
        .is_some_and(|entry| needs_durable_consent(&ctx.context, &entry.kind))
    {
        return Ok(());
    }
    let completed = admission
        .ok_or(WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresencePolicyUnavailable,
        ))
        .and_then(|admission| {
            let current = current_policy(ctx, Some(&admission))?;
            complete_consent(ctx, store, &current, nonce, admission, row)
        });
    completed.map_err(|error| {
        tracing::warn!(code = %error.code(), "approve: consent completion failed");
        presence_refusal(&error)
            .filter(|_| is_policy_busy(&error))
            .unwrap_or(Outcome::Unavailable)
    })
}

/// The current policy, read through `admission` when the request holds one.
fn current_policy(
    ctx: &DecisionContext,
    admission: Option<&PolicyAdmission>,
) -> Result<stellar_agent_core::approval::CurrentPresencePolicy, WalletError> {
    let authority = ctx
        .presence_authority
        .as_ref()
        .ok_or(WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresencePolicyUnavailable,
        ))?;
    let current = match admission {
        Some(admission) => authority.load_admitted(admission),
        None => authority.load_current_compare_only(),
    }?;
    ctx.context.check_policy(&current)?;
    Ok(current)
}

/// The immutable inputs [`apply_decision`] needs to act on the store.
///
/// The keyring store must already be initialised process-wide (via
/// `stellar_agent_network::keyring::init_platform_keyring_store` or the test
/// mock) before the first [`apply_decision`] call.
#[non_exhaustive]
pub struct DecisionContext {
    revocation: Option<Arc<dyn RevocationAccess>>,
    consent: Option<Arc<dyn ConsentRecording>>,
    intent_lookup: Option<Arc<dyn IntentLookup>>,
    /// Current signed authority for protected consent.
    pub presence_authority: Option<stellar_agent_core::approval::PresenceApprovalAuthority>,
    /// Serving profile context: the store name, the chain id, the endpoint host and
    /// the enrolled signer; its binding enters every attestation.
    pub context: stellar_agent_core::approval::ApprovalContext,
    /// Path to the profile's pending-approval store file.
    pub store_path: PathBuf,
    /// Keyring reference for the profile's attestation HMAC key.
    pub attestation_key_entry_ref: KeyringEntryRef,
    /// The profile's owner coordinates. The attestation key load refuses a
    /// key equal to the owner public key at any of them.
    pub owner: OwnerKeyContext,
    /// Acquires the audit sink of one decision for the profile's log.
    ///
    /// Every approve and reject acquires a sink and writes its row through it
    /// before the decision is persisted. A refused sink or row refuses the
    /// decision with [`Outcome::Unavailable`]. A revocation acquires its sink
    /// after the record is revoked.
    pub row_sink: OperatorRowSinkSource,
    /// Optional grant-store path override for the `ToolsetFirstInvokeGate`
    /// branch. Production passes `None` (the path is resolved from the profile
    /// name); integration tests pass `Some(temp_dir_path)` for isolation.
    grant_store_path_override: Option<PathBuf>,
}

impl DecisionContext {
    /// The state of the entry `nonce` in `store` for its page and for the
    /// answer to a repeated decision. Settled is an attested entry inside its
    /// waiting time, whose attestation decodes, whose stored terms agree and
    /// whose origin admits ordinary consent. The attestation key stays unread,
    /// because its keyring can ask the owner for a password, so the state does
    /// not prove that the attestation verifies.
    #[must_use]
    pub fn attested_consent_state(
        &self,
        store: &PendingApprovalStore,
        nonce: &str,
    ) -> ConsentState {
        let now_ms = match timefmt::now_unix_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => {
                tracing::warn!(%error, "consent state: system clock read failed");
                return ConsentState::NotSettled;
            }
        };
        store
            .get(nonce)
            .filter(|entry| {
                let view = PendingApprovalView::from_entry(entry, now_ms);
                view.attested
                    && !view.expired
                    && !matches!(view.summary, ApprovalSummaryView::Inconsistent { .. })
                    && entry.decoded_attestation_blob().is_some()
                    && check_consent_origin(&self.context, store, entry, self.consent.as_deref())
                        .is_ok()
            })
            .map_or(ConsentState::NotSettled, |entry| {
                ConsentState::settled(entry.attestation_for_agent())
            })
    }

    /// Installs the authenticated intent source used before opening the inbox.
    #[must_use]
    pub fn with_intent_lookup(mut self, lookup: Arc<dyn IntentLookup>) -> Self {
        self.intent_lookup = Some(lookup);
        self
    }

    pub(crate) fn lookup_intent(
        &self,
        nonce: &str,
        current: &stellar_agent_core::approval::CurrentPresencePolicy,
    ) -> Result<Option<stellar_agent_core::approval::ClassicIntent>, WalletError> {
        self.intent_lookup
            .as_ref()
            .map_or(Ok(None), |lookup| lookup.lookup(nonce, current))
    }

    /// Installs authenticated durable approval access for inbox revocation.
    #[must_use]
    pub fn with_revocation_access(mut self, access: Arc<dyn RevocationAccess>) -> Self {
        self.revocation = Some(access);
        self
    }

    /// Whether an authenticated pending page offers revocation.
    #[must_use]
    pub(crate) fn permits_revocation(&self, nonce: &str) -> bool {
        self.revocation.as_ref().is_some_and(|access| {
            access
                .lookup(nonce)
                .is_ok_and(|view| view.permits_inbox_revocation())
        })
    }

    /// Installs the durable consent of protected value approvals. A context
    /// without it refuses their consent.
    #[must_use]
    pub fn with_consent_recording(mut self, recording: Arc<dyn ConsentRecording>) -> Self {
        self.consent = Some(recording);
        self
    }

    /// Supplies the authority that mainnet decisions reload before persistence.
    #[must_use]
    pub fn with_presence_authority(
        mut self,
        authority: stellar_agent_core::approval::PresenceApprovalAuthority,
    ) -> Self {
        self.presence_authority = Some(authority);
        self
    }

    /// Construct a decision context. Production callers pass `None` for
    /// `grant_store_path_override`, and build `owner` with
    /// [`OwnerKeyContext::for_profile`] from the serving profile and its name.
    #[must_use]
    pub fn new(
        context: stellar_agent_core::approval::ApprovalContext,
        store_path: PathBuf,
        attestation_key_entry_ref: KeyringEntryRef,
        owner: OwnerKeyContext,
        row_sink: OperatorRowSinkSource,
        grant_store_path_override: Option<PathBuf>,
    ) -> Self {
        Self {
            revocation: None,
            consent: None,
            intent_lookup: None,
            presence_authority: None,
            context,
            store_path,
            attestation_key_entry_ref,
            owner,
            row_sink,
            grant_store_path_override,
        }
    }
}

/// A [`DecisionContext::row_sink`] that returns `writer` for every decision.
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn shared_writer(writer: Arc<Mutex<AuditWriter>>) -> OperatorRowSinkSource {
    Arc::new(move || Ok(OperatorRowSink::Writer(Arc::clone(&writer))))
}

/// A remote operator of a standard testnet profile, for tests that decide
/// without a passkey ceremony.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test fixture; a failed setup fails the test"
)]
pub mod remote_fixture {
    use std::path::Path;
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use stellar_agent_core::approval::{
        ApproverIdentity, OperatorApprovalCredential, OperatorApprovalCredentialStore,
        OperatorCredentialSource, RemoteApprovalAuthority, VerifiedPasskeyAssertion,
    };
    use stellar_agent_core::profile::caip2::Caip2;
    use stellar_agent_core::profile::schema::Profile;

    use super::RequestIdentity;

    const RP_ID: &str = "wallet.test.internal";

    /// The credential id of `seed`.
    #[must_use]
    pub fn credential_id(seed: u8) -> String {
        URL_SAFE_NO_PAD.encode([seed; 16])
    }

    /// Enables remote approval for the credentials `ids` in `profile` and
    /// saves it as `name` in `dir`.
    pub fn allow(name: &str, profile: &mut Profile, dir: &Path, ids: &[String]) {
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "bind": "127.0.0.1:8443",
                "rp_id": RP_ID,
                "allowed_credentials": ids,
            }))
            .unwrap(),
        );
        stellar_agent_core::profile::loader::save_to_dir(name, profile, dir).unwrap();
    }

    /// Enrolls the credential `id` in the store at `path`.
    pub fn enroll(path: &Path, id: &str) {
        let mut key = [0x04; 65];
        key[1] = 7;
        OperatorApprovalCredentialStore::new(path.to_owned())
            .enroll(OperatorApprovalCredential {
                credential_id_b64url: id.to_owned(),
                public_key_sec1_b64: URL_SAFE_NO_PAD.encode(key),
                rp_id: RP_ID.to_owned(),
                label: "device".to_owned(),
                registered_at_unix_ms: 1,
                sign_count: None,
                source: OperatorCredentialSource::Enrolled,
            })
            .unwrap();
    }

    /// A requester whose assertion for `nonce` was verified for the credential
    /// `id`, with its authorization read through `authority`.
    #[must_use]
    pub fn requester(authority: RemoteApprovalAuthority, id: &str, nonce: &str) -> RequestIdentity {
        let assertion = VerifiedPasskeyAssertion::new_verified(nonce, Ok::<(), ()>(())).unwrap();
        RequestIdentity::Remote {
            identity: ApproverIdentity::from_verified_passkey_assertion(id, assertion),
            authority: Arc::new(authority),
            chain: Caip2::Testnet,
            rp_id: RP_ID.to_owned(),
        }
    }
}

/// Approves `entry` under a fresh verified presence of the fixture
/// credential, as the loopback inbox's assertion route does.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test fixture; a failed setup fails the test"
)]
pub fn presence_approve(
    ctx: &DecisionContext,
    fixture: &stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
    entry: &PendingApproval,
) -> Outcome {
    apply_decision(
        ctx,
        Decision::Approve {
            nonce: entry.approval_nonce.clone(),
            shown_view_digest: Some(approval_view_digest(entry, &ctx.context.binding()).unwrap()),
        },
        RequestIdentity::Presence(fixture.presence(entry, &fixture.current_policy())),
    )
}

#[cfg(any(test, feature = "test-helpers"))]
impl DecisionContext {
    /// The writer of a context whose sink is a writer.
    ///
    /// # Panics
    /// Panics when the sink refuses or is an outbox.
    #[must_use]
    #[allow(clippy::panic, reason = "a test fixture without a writer is a bug")]
    pub fn writer_for_test(&self) -> Arc<Mutex<AuditWriter>> {
        match (self.row_sink)() {
            Ok(OperatorRowSink::Writer(writer)) => writer,
            _ => panic!("the context's sink is a writer"),
        }
    }
}

/// The outcome of an [`apply_decision`] call.
///
/// All variants are terminal, non-secret status values the HTTP layer maps onto
/// a JSON response. No raw error strings from the core approval layer are
/// propagated to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The durable record's secret-free revocation result, including a successful no-op.
    Revocation(RevocationView),
    /// A durable revocation or audit refusal.
    RevocationRefused(RevocationFailure),
    /// The approval was attested and recorded.
    Attested {
        /// [`PendingApproval::attestation_for_agent`] of the approved entry.
        attestation: Option<String>,
        /// Unix-ms expiry of the approved entry.
        expires_at_unix_ms: u64,
    },
    /// The grant of a `ToolsetFirstInvokeGate` was recorded.
    GrantActive,
    /// A reject wrote (or confirmed) a tombstone for the nonce.
    Rejected,
    /// The nonce was already resolved: attested, rejected, spent, or absent.
    AlreadyResolved {
        /// What the entry's page shows, so an answer to a repeated approve
        /// replaces a lost one without re-attesting.
        consent: ConsentState,
    },
    /// The entry has expired and can no longer be approved.
    Expired,
    /// The store is locked by another writer after the bounded retry window.
    Busy,
    /// The store or a dependency could not be reached (I/O, keyring, clock).
    Unavailable,
    /// The entry was created by a different OS user than the caller.
    UserMismatch,
    /// This request belongs to another profile or network.
    BindingMismatch,
    /// No entry with this nonce exists.
    NotFound,
    /// The entry's kind is not one the attest path supports (for example a
    /// passkey kind, whose interactive flow lives in the WebAuthn bridge).
    WrongKind,
    /// The entry's stored digest is not the digest of what it shows, or its
    /// envelope does not decode, so no surface can show what an attestation
    /// would approve. Nothing is attested and no row is written.
    Inconsistent,
    /// A remote requester the profile's current authorization does not
    /// admit: its credential is absent from `allowed_credentials` or from the
    /// operator-credential store, remote approval is disabled, or the
    /// authorization cannot be read. Nothing was attested and no row written.
    Unauthorized,
    /// Protected consent this surface cannot record, or an approve on any
    /// chain whose page showed other terms than the current entry holds
    /// (`approval.presence_changed`, see [`consent_changed`]). `code` is the
    /// stable `approval.*` code and `message` its fixed text, both from the
    /// fixed presence refusal table. Nothing was attested and no row written.
    PresenceRefused {
        /// The stable `approval.*` code.
        code: &'static str,
        /// The fixed operator-facing message of the code.
        message: &'static str,
    },
}

/// The mainnet presence refusal of `error`, when it is one: its stable code
/// and the fixed message of
/// [`stellar_agent_core::ApprovalFailure::presence_refusal_message`].
///
/// The message is fixed text, so a refusal carries no detail of the failure
/// and needs no `Clone` or `Eq` on the error.
#[must_use]
pub(crate) fn presence_refusal(error: &WalletError) -> Option<Outcome> {
    let WalletError::Approval(failure) = error else {
        return None;
    };
    Some(Outcome::PresenceRefused {
        code: failure.code(),
        message: failure.presence_refusal_message()?,
    })
}

/// The refusal of an approve whose page showed other terms than the entry
/// it would attest: `approval.presence_changed`, with its fixed text.
///
/// Both inboxes answer it, before any keyring read, row or store write, for
/// a view digest that is absent, malformed, or not the digest of the
/// current entry. Reloading the page renders the current entry and its
/// digest.
#[must_use]
pub fn consent_changed() -> Outcome {
    tracing::warn!("approve: the page showed other terms than the pending entry holds");
    presence_refusal(&WalletError::Approval(
        stellar_agent_core::ApprovalFailure::PresenceChanged,
    ))
    .unwrap_or(Outcome::Unavailable)
}

/// The body of an approve request: the digest its page rendered.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ShownViewDigest {
    view_digest: String,
}

/// The view digest an approve request body names: the JSON object
/// `{"view_digest":"<64 hex>"}`.
///
/// Any other body, including an empty one, a `null` digest, an unknown
/// member or a digest that is not 64 hex characters, is `None`, which the
/// approve refuses.
#[must_use]
pub fn shown_view_digest(body: &[u8]) -> Option<[u8; 32]> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !value.is_object() {
        return None;
    }
    let request: ShownViewDigest = serde_json::from_value(value).ok()?;
    decode_sha256_hex(&request.view_digest).ok()
}

/// The mainnet presence refusals, each with the stable code
/// [`presence_refusal`] answers it with.
fn presence_refusals() -> [stellar_agent_core::ApprovalFailure; 13] {
    use stellar_agent_core::ApprovalFailure as F;
    [
        F::PresenceRequired,
        F::PresenceInvalid,
        F::PresenceChanged,
        F::PresenceExpired,
        F::PresenceConsumed,
        F::PresencePolicyUnavailable,
        F::PresencePolicyBusy,
        F::PresenceBrowserRequired,
        F::PresenceUnavailable,
        F::PresenceCanceled,
        F::PresenceRemoteUnsupported,
        F::ListenerPolicyStale,
        F::OriginSignedRemote,
    ]
}

/// The presence refusal whose stable code is `code`, or `None` for a code
/// that is not one.
#[must_use]
pub(crate) fn presence_refusal_failure(code: &str) -> Option<stellar_agent_core::ApprovalFailure> {
    presence_refusals()
        .into_iter()
        .find(|failure| failure.code() == code)
}

/// The outcome of an entry check that refused a mainnet presence request, as
/// the inbox decision routes answer it.
///
/// An unknown, expired, rejected, spent, mismatched or inconsistent entry
/// keeps its decision outcome; an entry that already holds a consent cannot
/// take another ceremony; any other failure is unavailable.
#[must_use]
pub(crate) fn entry_outcome(error: &WalletError) -> Outcome {
    use stellar_agent_core::ApprovalFailure as F;
    let WalletError::Approval(failure) = error else {
        return Outcome::Unavailable;
    };
    match failure {
        F::NotFound { .. } => Outcome::NotFound,
        F::Expired { .. } => Outcome::Expired,
        F::Rejected { .. } | F::Consumed { .. } => Outcome::AlreadyResolved {
            consent: ConsentState::NotSettled,
        },
        F::UserMismatch { .. } => Outcome::UserMismatch,
        F::BindingMismatch { .. } => Outcome::BindingMismatch,
        F::WrongKind { .. } => Outcome::WrongKind,
        F::EntryInconsistent { .. } => Outcome::Inconsistent,
        F::AlreadyAttested { .. } => presence_refusal(&WalletError::Approval(F::PresenceConsumed))
            .unwrap_or(Outcome::Unavailable),
        _ => Outcome::Unavailable,
    }
}

/// Apply one operator [`Decision`] against the profile's approval store, on
/// behalf of `requester`.
///
/// This is synchronous file/keyring I/O plus at most one audit write (no
/// network), matching the CLI `approve` command's in-async-fn synchronous
/// house style. All authentication and CSRF checks happen at the HTTP boundary
/// before this is called; `requester` says WHO is deciding, not whether they
/// were authenticated.
///
/// # Panics
///
/// Never panics.
#[must_use]
pub fn apply_decision(
    ctx: &DecisionContext,
    decision: Decision,
    requester: RequestIdentity,
) -> Outcome {
    match decision {
        Decision::Approve {
            nonce,
            shown_view_digest,
        } => apply_approve(ctx, &nonce, shown_view_digest, requester, None),
        Decision::Reject { nonce } => apply_reject(ctx, &nonce, &requester, None),
        Decision::Revoke { nonce } => apply_revoke(ctx, &nonce, &requester, None),
    }
}

/// [`apply_decision`] for a request that holds `admission`, from
/// [`stellar_agent_core::approval::PresenceApprovalAuthority::admit`] or,
/// for a revocation,
/// [`stellar_agent_core::approval::PresenceApprovalAuthority::admit_exclusive`].
///
/// Every policy read of the decision runs through the guard, and a
/// revocation writes its durable record under the exclusive guard. An
/// approve releases the guard before its durable consent commit, which
/// takes the window lock. The decision takes no other policy-state lock.
pub(crate) fn apply_admitted_decision(
    ctx: &DecisionContext,
    decision: Decision,
    requester: RequestIdentity,
    admission: PolicyAdmission,
) -> Outcome {
    match decision {
        Decision::Approve {
            nonce,
            shown_view_digest,
        } => apply_approve(ctx, &nonce, shown_view_digest, requester, Some(admission)),
        Decision::Reject { nonce } => apply_reject(ctx, &nonce, &requester, Some(&admission)),
        Decision::Revoke { nonce } => apply_revoke(ctx, &nonce, &requester, Some(&admission)),
    }
}

/// Revokes `nonce` under one exclusive policy-state guard, taken before the
/// pending store. A request that holds `admission` passes it; otherwise a
/// protected decision takes its own. The policy read and the durable write both
/// run under that guard, so the lock is taken once and held throughout.
fn apply_revoke(
    ctx: &DecisionContext,
    nonce: &str,
    requester: &RequestIdentity,
    admission: Option<&PolicyAdmission>,
) -> Outcome {
    let Some(access) = &ctx.revocation else {
        return Outcome::Unavailable;
    };
    if !matches!(
        requester,
        RequestIdentity::Local | RequestIdentity::SignedOrigin(_)
    ) {
        return Outcome::Unauthorized;
    }
    let resolved = match resolve_requester(requester) {
        Ok(value) => value,
        Err(outcome) => return outcome,
    };
    #[cfg(any(test, feature = "test-helpers"))]
    revoke_hook::fire();
    let owned;
    let admission = match (admission, &ctx.presence_authority) {
        (Some(admission), _) => Some(admission),
        (None, Some(authority)) => match authority.admit_exclusive() {
            Ok(admission) => {
                owned = admission;
                Some(&owned)
            }
            Err(error) => return presence_refusal(&error).unwrap_or(Outcome::Unavailable),
        },
        (None, None) => None,
    };
    let lock = match admission.map(PolicyAdmission::exclusive) {
        Some(Some(lock)) => Some(lock),
        Some(None) => return Outcome::Unavailable,
        None => None,
    };
    let store = match open_store(ctx, "revoke") {
        Ok(store) => store,
        Err(outcome) => return outcome,
    };
    // The inbox entry gates authority; only the adapter selects the durable record.
    let entry = match load_and_validate_entry(&store, nonce, &resolved.identity, &[]) {
        Ok(entry) => entry,
        Err(error) => return entry_outcome(&error),
    };
    if matches!(
        entry.kind,
        ApprovalKind::Consumed { .. } | ApprovalKind::Rejected { .. }
    ) {
        return Outcome::Unauthorized;
    }
    let attribution = if let RequestIdentity::SignedOrigin(presence) = requester {
        if !ctx.context.requirements().is_protected() || presence.approval_nonce() != nonce {
            return Outcome::BindingMismatch;
        }
        let checked = current_policy(ctx, admission).and_then(|current| {
            presence.revalidate_rejection(&store, &ctx.context.binding(), current.policy())
        });
        if let Err(error) = checked {
            return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
        }
        Some(presence.credential_id_b64url())
    } else {
        None
    };
    let view = match access.lookup(nonce) {
        Ok(view) => view,
        Err(error) => return Outcome::RevocationRefused(error),
    };
    if view.is_noop() {
        return Outcome::Revocation(view);
    }
    if !view.permits_inbox_revocation() {
        return Outcome::Unauthorized;
    }
    let revoked = match lock {
        Some(lock) => access.revoke_held(nonce, resolved.surface, attribution.as_deref(), lock),
        None => access.revoke(nonce, resolved.surface, attribution.as_deref()),
    };
    match revoked {
        Ok(view) => Outcome::Revocation(view),
        Err(error) => Outcome::RevocationRefused(error),
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod revoke_hook {
    //! Runs a test action inside a revocation, after a signed-origin route
    //! consumed the challenge and recorded the counter, before the decision
    //! opens the pending store, reads the policy, and writes the durable
    //! record. The action runs on the thread that serves the request, so it
    //! is process-wide.

    use std::sync::Mutex;

    type Action = Box<dyn FnOnce() + Send>;

    static HOOK: Mutex<Option<Action>> = Mutex::new(None);

    /// Installs `action` for the next revocation that reaches that point.
    ///
    /// # Panics
    ///
    /// When a previous action panicked while the hook was locked.
    #[allow(clippy::unwrap_used, reason = "test seam")]
    pub fn install(action: impl FnOnce() + Send + 'static) {
        *HOOK.lock().unwrap() = Some(Box::new(action));
    }

    #[allow(clippy::unwrap_used, reason = "test seam")]
    pub(super) fn fire() {
        let action = HOOK.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
    }
}

/// A requester resolved against the current authorization.
struct Resolved {
    /// The identity the entry binding is checked against.
    identity: ApproverIdentity,
    /// The allowlist as read for this decision; empty for a local requester.
    allowed_credentials: Vec<String>,
    /// The surface the decision is attributed to.
    surface: Surface,
    /// The approver the attestation authenticates.
    approver: AttestedApprover,
}

impl Resolved {
    /// The operator credential ID the row of an approval redacts, for a remote
    /// requester. An approval with a mainnet passkey writes the row of its
    /// ceremony, which names the credential itself.
    fn operator_credential_id(&self) -> Option<&str> {
        match &self.approver {
            AttestedApprover::Remote {
                credential_id_b64url,
            } => Some(credential_id_b64url),
            _ => None,
        }
    }
}

/// Resolves `requester` into the identity and allowlist to gate with, the
/// surface to attribute the action to, and the approver to attest.
///
/// For [`RequestIdentity::Local`] and [`RequestIdentity::Presence`] this
/// derives `ApproverIdentity::OsUid(process_uid_for_attestation())`, on the
/// loopback surface. [`RequestIdentity::SignedOrigin`] derives the same
/// identity on [`Surface::ServeRemote`] with the presence's mainnet passkey
/// approver; its verified presence is the authorization. For
/// [`RequestIdentity::Remote`] it reads the current authorization through
/// [`authorize_remote`].
///
/// # Errors
///
/// Returns `Err(Outcome::Unavailable)` if process-UID derivation fails for
/// a requester bound by it, and `Err(Outcome::Unauthorized)` for a remote
/// requester the current authorization does not admit.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Outcome for a derivation failure"
)]
fn resolve_requester(requester: &RequestIdentity) -> Result<Resolved, Outcome> {
    let process_identity = || {
        process_uid_for_attestation()
            .map(ApproverIdentity::OsUid)
            .map_err(|e| {
                tracing::warn!(error = %e, "decision: process uid derivation failed");
                Outcome::Unavailable
            })
    };
    match requester {
        RequestIdentity::Local | RequestIdentity::Presence(_) => Ok(Resolved {
            identity: process_identity()?,
            allowed_credentials: Vec::new(),
            surface: Surface::Serve,
            approver: AttestedApprover::Local,
        }),
        RequestIdentity::SignedOrigin(presence) => Ok(Resolved {
            identity: process_identity()?,
            allowed_credentials: Vec::new(),
            surface: Surface::ServeRemote,
            approver: AttestedApprover::MainnetPasskey {
                credential_id_b64url: presence.credential_id_b64url(),
            },
        }),
        RequestIdentity::Remote { identity, .. } => {
            let (credential_id, allowed_credentials) = authorize_remote(requester)?;
            Ok(Resolved {
                identity: identity.clone(),
                allowed_credentials,
                surface: Surface::ServeRemote,
                approver: AttestedApprover::Remote {
                    credential_id_b64url: credential_id,
                },
            })
        }
    }
}

/// Reads a remote requester's authorization from disk now and returns its
/// credential ID and the current allowlist. A local requester needs none and
/// returns an empty ID and list.
///
/// # Errors
///
/// `Err(Outcome::Unauthorized)` when the identity is not a passkey
/// credential, or when the current profile and operator-credential store do
/// not admit it for the listener's chain and relying-party ID.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Outcome"
)]
fn authorize_remote(requester: &RequestIdentity) -> Result<(String, Vec<String>), Outcome> {
    let RequestIdentity::Remote {
        identity,
        authority,
        chain,
        rp_id,
    } = requester
    else {
        return Ok((String::new(), Vec::new()));
    };
    let ApproverIdentity::PasskeyCredential {
        credential_id_b64url,
        ..
    } = identity
    else {
        tracing::warn!("decision: a remote requester carries no passkey identity");
        return Err(Outcome::Unauthorized);
    };
    let authorization = authority
        .require_credential(credential_id_b64url, *chain, Some(rp_id))
        .map_err(|e| {
            tracing::warn!(code = %e.code(), "decision: remote requester is not authorized");
            Outcome::Unauthorized
        })?;
    Ok((
        credential_id_b64url.clone(),
        authorization.allowed_credentials().to_vec(),
    ))
}

#[cfg(test)]
pub(crate) mod wait_hook {
    //! Runs a test action right after a decision waited, before the checks
    //! that follow the wait.

    use std::cell::RefCell;

    type Action = Box<dyn FnOnce()>;

    /// A wait of a decision.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Wait {
        /// The keyring read of an approve's attestation key, which can ask
        /// the owner for a password.
        Key,
        /// The acquisition, drain or rotation of the audit sink, which an
        /// approve and a reject share.
        AuditSink,
    }

    thread_local! {
        static HOOK: RefCell<Option<(Wait, Action)>> = const { RefCell::new(None) };
    }

    /// Installs `action` for the end of the next `wait` on this thread.
    pub(crate) fn install(wait: Wait, action: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some((wait, Box::new(action))));
    }

    pub(super) fn fire(ended: Wait) {
        let action = HOOK.with(|hook| hook.borrow_mut().take_if(|(wait, _)| *wait == ended));
        if let Some((_, action)) = action {
            action();
        }
    }
}

/// Opens the profile's approval store, mapping [`ApprovalError::WriterLocked`]
/// and any other open failure directly onto a terminal [`Outcome`].
///
/// The approve, reject and revoke paths open the store through this helper,
/// so they share one lock-contention / unavailable mapping.
fn open_store(ctx: &DecisionContext, op: &'static str) -> Result<PendingApprovalStore, Outcome> {
    open_with_retry(
        &ctx.store_path,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|e| match e {
        ApprovalError::WriterLocked => Outcome::Busy,
        other => {
            tracing::warn!(error = %other, op, "approval store open failed");
            Outcome::Unavailable
        }
    })
}

/// Whether `err` reports an entry another handle already attested.
fn is_already_attested(err: &WalletError) -> bool {
    matches!(
        err,
        WalletError::Approval(stellar_agent_core::ApprovalFailure::AlreadyAttested { .. })
    )
}

/// The answer to an entry that is not, or no longer, the pending entry the
/// page showed.
fn shown_entry_refusal(error: &WalletError) -> Outcome {
    if matches!(
        error,
        WalletError::Approval(stellar_agent_core::ApprovalFailure::PresenceChanged)
    ) {
        return consent_changed();
    }
    let outcome = presence_refusal(error).unwrap_or_else(|| entry_outcome(error));
    if outcome == Outcome::Unavailable {
        tracing::warn!(%error, "approve: entry validation failed");
    }
    outcome
}

fn apply_approve(
    ctx: &DecisionContext,
    nonce: &str,
    shown_view_digest: Option<[u8; 32]>,
    requester: RequestIdentity,
    admission: Option<PolicyAdmission>,
) -> Outcome {
    let resolved = match resolve_requester(&requester) {
        Ok(resolved) => resolved,
        Err(outcome) => return outcome,
    };
    if ctx.context.requirements().is_protected()
        && matches!(requester, RequestIdentity::Remote { .. })
    {
        return presence_refusal(&WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresenceRemoteUnsupported,
        ))
        .unwrap_or(Outcome::Unavailable);
    }
    let presence_bearing = matches!(
        requester,
        RequestIdentity::Presence(_) | RequestIdentity::SignedOrigin(_)
    );
    if ctx.context.requirements().is_protected() && !presence_bearing {
        return presence_refusal(&WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresenceRequired,
        ))
        .unwrap_or(Outcome::Unavailable);
    }
    // A protected approve reads the policy and verifies consent under one
    // shared guard, taken before the pending store.
    let admission = match (admission, &ctx.presence_authority) {
        (None, Some(authority)) if ctx.context.requirements().is_protected() => {
            match authority.admit() {
                Ok(admission) => Some(admission),
                Err(error) => return presence_refusal(&error).unwrap_or(Outcome::Unavailable),
            }
        }
        (admission, _) => admission,
    };
    if ctx.context.requirements().is_protected()
        && let Err(error) = current_policy(ctx, admission.as_ref())
    {
        return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
    }
    let store = match open_store(ctx, "approve") {
        Ok(s) => s,
        Err(outcome) => return outcome,
    };

    if let Some(entry) = store.get(nonce) {
        // Missing recording refuses before origin inspection or any key read.
        if ctx.consent.is_none() && needs_durable_consent(&ctx.context, &entry.kind) {
            tracing::warn!("approve: no durable consent recording for a protected value approval");
            return Outcome::Unavailable;
        }
        if let Err(error) =
            check_consent_origin(&ctx.context, &store, entry, ctx.consent.as_deref())
        {
            return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
        }
    }
    let entry = match load_and_validate_entry(
        &store,
        nonce,
        &resolved.identity,
        &resolved.allowed_credentials,
    ) {
        Ok(e) => e,
        Err(e) => {
            if !is_already_attested(&e) {
                return shown_entry_refusal(&e);
            }
            // A lost response is shown again without re-attesting.
            let consent = ctx.attested_consent_state(&store, nonce);
            if !ctx.context.requirements().is_protected() {
                return Outcome::AlreadyResolved { consent };
            }
            // A repeated approve of a value entry completes the durable
            // consent an earlier approve may have left.
            if let Err(outcome) =
                complete_admitted(ctx, store, nonce, admission, ConsentRowSource::Recovered)
            {
                return outcome;
            }
            return presence_refusal(&WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceConsumed,
            ))
            .unwrap_or(Outcome::Unavailable);
        }
    };

    // The approve attests only what the page rendered: the digest the request
    // returned must be the digest of the entry validated above. No digest
    // refuses as a stale one does.
    if let Err(error) = check_shown_terms(&entry, &ctx.context.binding(), shown_view_digest) {
        return shown_entry_refusal(&error);
    }
    if publishes_consent(ctx, &entry.kind)
        && let Err(error) = precheck_consent(ctx, &entry)
    {
        return entry_outcome(&error);
    }
    // Release the store lock BEFORE the keyring read: `load_attestation_key`
    // can block on an interactive platform-keychain prompt, and holding the
    // advisory file lock across that wait would starve the agent's own
    // simulate/insert calls on this profile's store for the prompt's
    // duration. Another process can change the entry in the meantime, so
    // every check runs again on the entry read after the wait.
    drop(store);

    let key = match load_attestation_key(&ctx.attestation_key_entry_ref, &ctx.owner) {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(
                code = %e.code(),
                error = %e,
                "approve: attestation key load failed"
            );
            return Outcome::Unavailable;
        }
    };
    #[cfg(test)]
    wait_hook::fire(wait_hook::Wait::Key);

    let mut store = match open_store(ctx, "approve-persist") {
        Ok(s) => s,
        Err(outcome) => return outcome,
    };
    if let Some(current) = store.get(nonce)
        && let Err(error) =
            check_consent_origin(&ctx.context, &store, current, ctx.consent.as_deref())
    {
        return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
    }
    let entry = match reload_shown_entry(
        &store,
        nonce,
        &resolved.identity,
        &resolved.allowed_credentials,
        &ctx.context.binding(),
        shown_view_digest,
    ) {
        Ok(entry) => entry,
        Err(error) if is_already_attested(&error) => {
            // Another handle attested this entry during the key wait: no row
            // was written here, and the stored approval is the one to answer
            // with once a value entry's consent is durable.
            let consent = ctx.attested_consent_state(&store, nonce);
            return match complete_admitted(
                ctx,
                store,
                nonce,
                admission,
                ConsentRowSource::Recovered,
            ) {
                Ok(()) => Outcome::AlreadyResolved { consent },
                Err(outcome) => outcome,
            };
        }
        Err(error) => return shown_entry_refusal(&error),
    };
    // A published consent attests only while its evidence reservation still
    // holds: the precheck reacquires it before the row.
    let publishes = publishes_consent(ctx, &entry.kind);
    let reservation = if publishes {
        match precheck_consent(ctx, &entry) {
            Ok(reservation) => reservation,
            Err(error) => {
                tracing::warn!(code = %error.code(), "approve: consent admission refused");
                return entry_outcome(&error);
            }
        }
    } else {
        None
    };

    // The consent row is written before the attestation is persisted, so a
    // sink that cannot be used refuses the decision.
    let event_kind = audit_event_kind(resolved.operator_credential_id(), true);
    let sink = match acquire_sink(ctx, event_kind) {
        Ok(sink) => sink.with_evidence_reservation(reservation),
        Err(outcome) => return outcome,
    };
    let mut guard = None;
    let audit = match prepare_row(&sink, &mut guard, event_kind) {
        Ok(audit) => audit,
        Err(outcome) => return outcome,
    };

    // The passkey, the profile and the durable record can each change while
    // the keyring and the audit log wait. The row is prepared, so no wait for
    // the log follows these three checks.
    if let Err(outcome) = authorize_remote(&requester) {
        return outcome;
    }
    if let Err(error) = check_consent_origin(&ctx.context, &store, &entry, ctx.consent.as_deref()) {
        return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
    }
    if let Err(error) = check_consent_revocation(&ctx.context, &entry, ctx.consent.as_deref()) {
        return entry_outcome(&error);
    }
    let grant_override = ctx.grant_store_path_override.clone();
    let profile_name = ctx.context.profile_name.as_str();
    let current;
    let authorization = match requester {
        RequestIdentity::Presence(presence) | RequestIdentity::SignedOrigin(presence) => {
            current = match current_policy(ctx, admission.as_ref()) {
                Ok(current) => current,
                Err(error) => return presence_refusal(&error).unwrap_or(Outcome::Unavailable),
            };
            match &admission {
                Some(admission) => ConsentAuthorization::PresenceAdmitted {
                    presence,
                    policy: current.policy(),
                    admission,
                },
                None => ConsentAuthorization::Presence {
                    presence,
                    policy: current.policy(),
                },
            }
        }
        _ => ConsentAuthorization::Standard(&resolved.approver),
    };
    // A published consent needs the strict attester's anchored row and its
    // publication handoff.
    let attester = if publishes {
        attest_strictly
    } else {
        attest_and_persist
    };
    let result = attester(
        &mut store,
        &entry,
        &key,
        &ctx.context.binding(),
        resolved.surface,
        ConsentAudit::Prepared(audit),
        authorization,
        |req: &stellar_agent_core::approval::ToolsetGrantRequest<'_>, grant_key: &[u8; 32]| {
            stellar_agent_toolsets_runtime::record_first_invoke_grant(
                profile_name,
                req.grant_id,
                req.toolset_name,
                req.install_id,
                req.package_version,
                req.package_shasum,
                req.capability,
                req.destination,
                req.asset,
                req.amount_min_stroops,
                req.amount_max_stroops,
                req.process_uid,
                req.now_unix_ms,
                grant_key,
                req.binding,
                grant_override.clone(),
            )
            .map(|_grant| ())
            .map_err(|e| e.to_string())
        },
    );

    // Both parts go: the consent completes and the answer leaves with the log
    // free for the next writer.
    drop(guard);
    drop(sink);

    match result {
        Ok(attestation) => {
            if let Err(outcome) =
                complete_admitted(ctx, store, nonce, admission, ConsentRowSource::Written)
            {
                return outcome;
            }
            match entry.kind {
                ApprovalKind::ToolsetFirstInvokeGate { .. } => Outcome::GrantActive,
                _ => Outcome::Attested {
                    attestation,
                    expires_at_unix_ms: entry.expires_at_unix_ms,
                },
            }
        }
        Err(e) => {
            if let Some(refusal) = presence_refusal(&e) {
                return refusal;
            }
            match entry_outcome(&e) {
                // Attestation answers a user mismatch as unavailable. A
                // refused consent row lands here too: nothing was persisted.
                Outcome::UserMismatch | Outcome::Unavailable => {
                    tracing::warn!(error = %e, "approve: attest_and_persist failed");
                    Outcome::Unavailable
                }
                outcome => outcome,
            }
        }
    }
}

/// [`attest_and_persist_with_row`] answering as [`attest_and_persist`] does;
/// the entry's publication handoff carries the reference of a queued row.
#[allow(
    clippy::too_many_arguments,
    reason = "the signature of attest_and_persist, which this attester replaces"
)]
fn attest_strictly(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key: &[u8],
    binding: &stellar_agent_core::approval::AttestationBinding<'_>,
    surface: Surface,
    audit: ConsentAudit<'_>,
    auth: ConsentAuthorization<'_>,
    grant: impl FnOnce(
        &stellar_agent_core::approval::ToolsetGrantRequest<'_>,
        &[u8; 32],
    ) -> Result<(), String>,
) -> Result<Option<String>, WalletError> {
    attest_and_persist_with_row(store, entry, key, binding, surface, audit, auth, grant)
        .map(|(attestation, _)| attestation)
}

/// The audit event kind a decision writes, for the log of a decision refused
/// before its row. `credential_id` is the credential the row names: an
/// approval at the signed origin names none, because its `approval_attested`
/// row carries the ceremony instead.
fn audit_event_kind(credential_id: Option<&str>, approve: bool) -> &'static str {
    match (credential_id.is_some(), approve) {
        (false, true) => "approval_attested",
        (true, true) => "approval_attested_remote",
        (false, false) => "approval_rejected",
        (true, false) => "approval_rejected_remote",
    }
}

/// Acquires the audit sink of one decision, which the caller drops before it
/// answers.
///
/// # Errors
/// [`Outcome::Unavailable`] when the log and its outbox refuse.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Outcome"
)]
fn acquire_sink(
    ctx: &DecisionContext,
    event_kind: &'static str,
) -> Result<OperatorRowSink, Outcome> {
    (ctx.row_sink)().map_err(|error| {
        tracing::warn!(
            code = %error.code(),
            event_kind,
            "decision: the audit sink refuses; the entry stays pending"
        );
        Outcome::Unavailable
    })
}

/// Completes every wait of the decision's audit row, so the checks that follow
/// it are the last ones before the row. A decision they refuse drops the
/// prepared row, which writes and anchors nothing. `guard` holds the writer
/// until the decision drops it.
///
/// # Errors
/// [`Outcome::Unavailable`] for a sink that cannot take the row, and for a
/// poisoned writer mutex: it may guard a writer left mid-append, so it is never
/// recovered.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Outcome"
)]
fn prepare_row<'g, 's: 'g>(
    sink: &'s OperatorRowSink,
    guard: &'g mut Option<std::sync::MutexGuard<'s, AuditWriter>>,
    event_kind: &'static str,
) -> Result<PreparedConsentAudit<'g>, Outcome> {
    let Some(audit) = sink.audit(guard) else {
        tracing::error!(
            event_kind,
            "decision: audit writer mutex poisoned; the entry stays pending"
        );
        return Err(Outcome::Unavailable);
    };
    let prepared = audit.prepare().map_err(|error| {
        tracing::warn!(
            %error,
            event_kind,
            "decision: the audit row cannot be written; the entry stays pending"
        );
        Outcome::Unavailable
    })?;
    #[cfg(test)]
    wait_hook::fire(wait_hook::Wait::AuditSink);
    Ok(prepared)
}

fn apply_reject(
    ctx: &DecisionContext,
    nonce: &str,
    requester: &RequestIdentity,
    admission: Option<&PolicyAdmission>,
) -> Outcome {
    // A signed-origin reject stands on the assertion that verified for this
    // entry; one for another entry or without protection decides nothing.
    if let RequestIdentity::SignedOrigin(presence) = requester {
        if !ctx.context.requirements().is_protected() {
            return Outcome::BindingMismatch;
        }
        if presence.approval_nonce() != nonce {
            return Outcome::BindingMismatch;
        }
    }
    let mut store = match open_store(ctx, "reject") {
        Ok(s) => s,
        Err(outcome) => return outcome,
    };

    // Idempotency + capture-before-mutate: read what we need, then mutate.
    // The full entry is cloned (not just its fields) because the
    // ApproverIdentity check below needs `process_uid` and `approval_nonce`.
    let Some(entry) = store.get(nonce).cloned() else {
        return Outcome::AlreadyResolved {
            consent: ConsentState::NotSettled,
        };
    };
    if matches!(
        entry.kind,
        ApprovalKind::Rejected { .. } | ApprovalKind::Consumed { .. }
    ) || entry.attestation_blob_b64.is_some()
    {
        // A protected consent counts once it is durable, which a rejection
        // neither checks nor completes.
        let consent = if ctx.context.requirements().is_protected() {
            ConsentState::NotSettled
        } else {
            ctx.attested_consent_state(&store, nonce)
        };
        return Outcome::AlreadyResolved { consent };
    }

    // A reject requires the requester to be authorized for the entry, as an
    // approve does through `load_and_validate_entry`: both check
    // `is_authorized_for_entry`, so a `RequestIdentity::Remote` reject passes
    // the same allowlist and entry-binding checks as an approve. A remote
    // requester's authorization is read here, after the store lock is held,
    // and again once the audit row is prepared.
    let resolved = match resolve_requester(requester) {
        Ok(resolved) => resolved,
        Err(outcome) => return outcome,
    };
    if !resolved.identity.is_authorized_for_entry(
        &entry.process_uid,
        &entry.approval_nonce,
        &resolved.allowed_credentials,
    ) {
        return Outcome::UserMismatch;
    }

    let now_ms = match timefmt::now_unix_ms() {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "reject: system clock read failed");
            return Outcome::Unavailable;
        }
    };

    // The rejection row is written before the rejection is persisted, so a
    // rejection never takes effect without its row. The entry was read above
    // from this store, which holds its lock until it drops, so it is still the
    // entry being rejected.
    let credential_id = match &resolved.approver {
        AttestedApprover::Remote {
            credential_id_b64url,
        }
        | AttestedApprover::MainnetPasskey {
            credential_id_b64url,
        } => Some(credential_id_b64url.as_str()),
        _ => None,
    };
    let event_kind = audit_event_kind(credential_id, false);
    let sink = match acquire_sink(ctx, event_kind) {
        Ok(sink) => sink,
        Err(outcome) => return outcome,
    };
    let mut guard = None;
    let prepared = match prepare_row(&sink, &mut guard, event_kind) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };

    // Current authorization, listener pin, credential, and both signed-presence
    // deadlines must hold before the row, with no wait for the log in between.
    if let Err(outcome) = authorize_remote(requester) {
        return outcome;
    }
    if let RequestIdentity::SignedOrigin(presence) = requester {
        let checked = current_policy(ctx, admission).and_then(|current| {
            presence.revalidate_rejection(&store, &ctx.context.binding(), current.policy())
        });
        if let Err(error) = checked {
            return presence_refusal(&error).unwrap_or_else(|| entry_outcome(&error));
        }
    }
    let kind_name = entry.kind.kind_name().to_owned();
    let audit_entry = match credential_id {
        Some(cred_id) => AuditEntry::new_approval_rejected_remote(
            kind_name,
            nonce,
            cred_id,
            uuid::Uuid::new_v4().to_string(),
        ),
        None => AuditEntry::new_approval_rejected(
            kind_name,
            nonce,
            resolved.surface.as_str(),
            uuid::Uuid::new_v4().to_string(),
        ),
    };
    if let Err(e) = prepared.write(audit_entry) {
        tracing::warn!(
            error = %e,
            event_kind,
            "reject: the rejection row was not confirmed; the entry stays pending"
        );
        return Outcome::Unavailable;
    }
    drop(guard);
    drop(sink);

    // A persist failure here leaves a row recording a rejection that did not
    // take effect; the entry stays pending.
    match store.reject(nonce, now_ms, REJECT_TOMBSTONE_TTL_MS) {
        Ok(true) => Outcome::Rejected,
        Ok(false) => {
            // The store lock keeps the validated entry present through this call.
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled,
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "reject: store reject failed after the rejection row");
            Outcome::Unavailable
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::remote_fixture::credential_id;
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_core::approval::attestation::{compute_attestation_v4, verify_attestation};
    use stellar_agent_core::approval::operator_credentials::OperatorApprovalCredentialStore;
    use stellar_agent_core::approval::store::{ConsumedOutcome, PaymentRecoveryContext};
    use stellar_agent_core::approval::{
        DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, decode_sha256_hex, fixtures,
        process_uid_for_attestation,
    };
    use stellar_agent_core::profile::{Profile, ProtectionSetting};
    use tempfile::TempDir;

    const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    struct Fixture {
        _dir: TempDir,
        ctx: DecisionContext,
        raw_key: [u8; 32],
    }

    fn seed_key(service: &str) -> [u8; 32] {
        let key = [0xABu8; 32];
        let entry = KeyringEntry::new(service, "default").unwrap();
        entry.set_password(&URL_SAFE_NO_PAD.encode(key)).unwrap();
        key
    }

    fn testnet_profile(setting: ProtectionSetting) -> Profile {
        Profile::builder_testnet("svc", "default", "nonce", "default")
            .protections(setting)
            .build()
    }

    fn fixture(tag: &str) -> Fixture {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("default.toml");
        let audit_path = dir.path().join("audit.log");
        let grant_path = dir.path().join("grants.toml");
        let svc = format!("stellar-agent-attestation-ui-{tag}");
        let raw_key = seed_key(&svc);
        let audit_writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_path, None).expect("open audit writer"),
        ));
        let ctx = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(
                "ui-test",
                &stellar_agent_core::profile::schema::Profile::builder_testnet(
                    "svc", "default", "nonce", "default",
                )
                .build(),
            ),
            store_path,
            KeyringEntryRef::new(svc, "default"),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("ui-test"),
            shared_writer(audit_writer),
            Some(grant_path),
        )
        .with_consent_recording(Arc::new(crate::tests::RecordingConsent::default()));
        Fixture {
            _dir: dir,
            ctx,
            raw_key,
        }
    }

    fn uid() -> String {
        process_uid_for_attestation().expect("uid available on test host")
    }

    #[test]
    #[serial]
    fn retained_protected_evidence_refuses_ordinary_consent() {
        let storage = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for evidence in [
            "intent",
            "v5",
            "v6",
            "missing-probe",
            "unavailable-probe",
            "ordinary",
            "clawback",
            "clawback-v5",
        ] {
            let mut f = fixture("retained-consent");
            let core = matches!(evidence, "v5" | "v6" | "clawback-v5").then(|| {
                stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::on_chain(
                    "ui-test",
                    stellar_agent_core::profile::caip2::Caip2::Testnet,
                )
            });
            let mut entry = fixtures::payment_pending(
                SOURCE_G,
                DEST_G,
                "XLM",
                10,
                None,
                100,
                7,
                uid(),
                DEFAULT_TTL_MS,
            );
            match evidence {
                "intent" => {
                    entry.subject_kind =
                        stellar_agent_core::approval::subject::SubjectKind::IntentDigest
                }
                "clawback" => {
                    entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                        "stellar:testnet".into(),
                        "USD".into(),
                        DEST_G.into(),
                        uid(),
                        DEFAULT_TTL_MS,
                    )
                    .unwrap();
                    f.ctx.consent = None;
                }
                "v5" | "v6" | "clawback-v5" => {
                    let core = core.as_ref().unwrap();
                    let store = if evidence == "clawback-v5" {
                        entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                            "stellar:testnet".into(),
                            "USD".into(),
                            DEST_G.into(),
                            uid(),
                            DEFAULT_TTL_MS,
                        )
                        .unwrap();
                        core.consent(&entry).0
                    } else if evidence == "v5" {
                        entry = core.payment(DEFAULT_TTL_MS);
                        core.consent(&entry).0
                    } else {
                        let (pending, intent) = core.intent_payment(DEFAULT_TTL_MS);
                        entry = pending;
                        core.intent_consent(&entry, &intent).0
                    };
                    entry = store.get(&entry.approval_nonce).unwrap().clone();
                    f.ctx.store_path = core.store_path();
                    let standard = testnet_profile(ProtectionSetting::Standard);
                    stellar_agent_core::profile::loader::save(core.name(), &standard).unwrap();
                }
                "missing-probe" => f.ctx.consent = None,
                "unavailable-probe" => {
                    let recording = Arc::new(crate::tests::RecordingConsent::default());
                    recording
                        .origin_unavailable
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    f.ctx.consent = Some(recording);
                }
                _ => {}
            }
            let mut store = PendingApprovalStore::open(f.ctx.store_path.clone()).unwrap();
            if core.is_none() {
                store
                    .insert(entry.clone(), entry.created_at_unix_ms)
                    .unwrap();
            }
            assert_eq!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                entry.attestation_version
            );
            let result =
                check_consent_origin(&f.ctx.context, &store, &entry, f.ctx.consent.as_deref());
            if matches!(evidence, "ordinary" | "clawback") {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "approval.presence_policy_unavailable",
                    "{evidence}"
                );
            }
            drop(store);
            let inbox_before = std::fs::read(&f.ctx.store_path).unwrap();
            let audit_path = f._dir.path().join("audit.log");
            let audit_before = std::fs::read(&audit_path).unwrap_or_default();
            let outcome = apply_decision(
                &f.ctx,
                Decision::Approve {
                    nonce: entry.approval_nonce.clone(),
                    shown_view_digest: approval_view_digest(&entry, &f.ctx.context.binding()).ok(),
                },
                RequestIdentity::Local,
            );
            if matches!(evidence, "ordinary" | "clawback") {
                assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
            } else {
                assert!(
                    matches!(
                        outcome,
                        Outcome::PresenceRefused {
                            code: "approval.presence_policy_unavailable",
                            ..
                        }
                    ),
                    "{evidence}: {outcome:?}"
                );
                assert_eq!(std::fs::read(&audit_path).unwrap_or_default(), audit_before);
                assert_eq!(std::fs::read(&f.ctx.store_path).unwrap(), inbox_before);
            }
        }
    }

    fn retained_marker_case(markers: &[&str]) {
        use std::sync::atomic::Ordering;
        use stellar_agent_core::approval::{
            ApprovalContext, protected_fixtures::ProtectedConsentFixture,
        };
        let core = ProtectedConsentFixture::on_chain("origin-markers", Caip2::Testnet);
        let ordinary = core.payment(DEFAULT_TTL_MS);
        let (store, _) = core.consent(&ordinary);
        let receipt = store
            .get(&ordinary.approval_nonce)
            .unwrap()
            .mainnet_presence
            .clone();
        drop(store);
        let policy = core.current_policy();
        let path = core.home().join("marker-probe.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let standard = testnet_profile(ProtectionSetting::Standard);
        stellar_agent_core::profile::loader::save(core.name(), &standard).unwrap();
        let context = ApprovalContext::from_profile(core.name(), &standard);
        let recorder = crate::tests::RecordingConsent::default();
        for &marker in markers {
            let mut entry = ordinary.clone();
            recorder
                .origin_protected
                .store(marker == "durable", Ordering::SeqCst);
            if marker.starts_with("clawback") {
                entry.kind = ApprovalKind::TrustlineClawbackOptIn {
                    network: Caip2::Testnet.caip2_str().into(),
                    code: "USD".into(),
                    issuer: DEST_G.into(),
                };
            }
            match marker {
                "v5" => entry.attestation_version = 5,
                "v6" => entry.attestation_version = 6,
                "presence" => entry.mainnet_presence = receipt.clone(),
                "passkey" | "clawback-passkey" => entry.attested_approver = Some(AttestedApprover::MainnetPasskey { credential_id_b64url: "retained".into() }),
                "publication" => entry.consent_publication = Some(serde_json::from_value(serde_json::json!({
                    "v": 1, "sink": "direct_anchored", "subject": "00".repeat(32), "tag": "00".repeat(32),
                })).unwrap()),
                "intent" => entry.subject_kind = stellar_agent_core::approval::subject::SubjectKind::IntentDigest,
                _ => {}
            }
            let result = check_consent_origin(&context, &store, &entry, Some(&recorder));
            if matches!(marker, "ordinary" | "clawback") {
                assert!(result.is_ok(), "{marker}: {result:?}");
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "approval.presence_policy_unavailable",
                    "{marker}"
                );
            }
        }
        let protected = ApprovalContext::from_profile(core.name(), core.profile());
        recorder.origin_unavailable.store(true, Ordering::SeqCst);
        let calls = recorder.origin_calls.load(Ordering::SeqCst);
        assert!(check_consent_origin(&protected, &store, &ordinary, Some(&recorder)).is_ok());
        assert_eq!(
            recorder.origin_calls.load(Ordering::SeqCst),
            calls,
            "protected admission skips origin lookup"
        );
        assert!(check_consent_origin(&protected, &store, &ordinary, None).is_ok());
        let recovered = store
            .bind_payment(
                stellar_agent_core::approval::store::PaymentRecoveryContext {
                    profile: core.name(),
                    chain: Caip2::Testnet,
                    requirements: core.profile().protection_requirements(),
                    policy: &policy,
                    operation: Some(([7; 16], ordinary.expires_at_unix_ms + 1)),
                },
                ordinary.clone(),
                ordinary.created_at_unix_ms,
            )
            .unwrap();
        recorder.origin_unavailable.store(false, Ordering::SeqCst);
        recorder.origin_protected.store(false, Ordering::SeqCst);
        assert_eq!(
            check_consent_origin(&context, &store, &recovered, Some(&recorder))
                .unwrap_err()
                .code(),
            "approval.presence_policy_unavailable"
        );
        assert!(check_consent_origin(&protected, &store, &recovered, None).is_ok());
    }

    #[test]
    #[serial]
    fn retained_origin_scope() {
        {
            let core = ProtectedConsentFixture::on_chain("stored-protections", Caip2::Testnet);
            let entry = core.payment(DEFAULT_TTL_MS);
            let store = PendingApprovalStore::open(core.home().join("stored-probe.toml")).unwrap();
            let standard = testnet_profile(ProtectionSetting::Standard);
            let context =
                stellar_agent_core::approval::ApprovalContext::from_profile(core.name(), &standard);
            let recorder = crate::tests::RecordingConsent::default();

            assert_eq!(
                check_consent_origin(&context, &store, &entry, Some(&recorder))
                    .unwrap_err()
                    .code(),
                "approval.presence_required"
            );

            let profile_path = stellar_agent_core::profile::loader::default_profile_dir()
                .unwrap()
                .join(format!("{}.toml", core.name()));
            std::fs::write(&profile_path, "not valid toml [").unwrap();
            assert_eq!(
                check_consent_origin(&context, &store, &entry, Some(&recorder))
                    .unwrap_err()
                    .code(),
                "validation.config_invalid"
            );

            std::fs::remove_file(&profile_path).unwrap();
            assert!(check_consent_origin(&context, &store, &entry, Some(&recorder)).is_ok());
        }
        retained_marker_case(&["ordinary", "clawback"]);
    }

    macro_rules! retained_marker {
        ($name:ident, $marker:literal) => {
            #[test]
            #[serial]
            fn $name() {
                retained_marker_case(&[$marker]);
            }
        };
    }
    retained_marker!(retained_v5, "v5");
    retained_marker!(retained_v6, "v6");
    retained_marker!(retained_presence, "presence");
    retained_marker!(retained_passkey, "passkey");
    retained_marker!(retained_publication, "publication");
    retained_marker!(retained_intent, "intent");
    retained_marker!(retained_durable, "durable");
    retained_marker!(retained_clawback_passkey, "clawback-passkey");

    #[test]
    #[serial]
    fn remote_authentication_precedes_consent_admission() {
        let storage = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for chain in ["standard", "protected-testnet", "mainnet"] {
            let mut f = fixture("remote-admission");
            if chain != "standard" {
                let profile = if chain == "mainnet" {
                    stellar_agent_core::profile::Profile::builder_mainnet(
                        "https://rpc.example.invalid",
                        "svc",
                        "default",
                        "nonce",
                        "default",
                    )
                    .build()
                } else {
                    testnet_profile(ProtectionSetting::MainnetEquivalent)
                };
                f.ctx.context = stellar_agent_core::approval::ApprovalContext::from_profile(
                    "ui-test", &profile,
                );
            }
            allow(&f, &[]);
            enroll(&f, &credential_id(1));
            f.ctx.consent = None;
            let nonce = insert(&f.ctx, payment_entry(DEFAULT_TTL_MS));
            let before = std::fs::read(&f.ctx.store_path).unwrap();
            let outcome = apply_decision(
                &f.ctx,
                approve_shown(&f.ctx, nonce.clone()),
                remote_requester(&f, &credential_id(1), &nonce),
            );
            assert_eq!(outcome, Outcome::Unauthorized, "{chain}");
            assert_eq!(std::fs::read(&f.ctx.store_path).unwrap(), before);
        }
    }

    #[test]
    #[serial]
    fn revocation_adapter_default_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let f = fixture("revocation-default");
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            10,
            None,
            100,
            7,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = insert(&f.ctx, entry);
        let before = std::fs::read(&f.ctx.store_path).unwrap();
        let audit = std::fs::read(f._dir.path().join("audit.log")).unwrap();
        assert!(!f.ctx.permits_revocation(&nonce));
        let page = "<body>pending</body>".to_owned();
        assert_eq!(
            crate::templates::with_revocation_control(
                page.clone(),
                &f.ctx,
                &nonce,
                &serde_json::json!({})
            ),
            page
        );
        assert_eq!(
            apply_decision(&f.ctx, Decision::Revoke { nonce }, RequestIdentity::Local),
            Outcome::Unavailable
        );
        assert_eq!(std::fs::read(&f.ctx.store_path).unwrap(), before);
        assert_eq!(
            std::fs::read(f._dir.path().join("audit.log")).unwrap(),
            audit
        );
    }

    fn insert(ctx: &DecisionContext, entry: PendingApproval) -> String {
        let nonce = entry.approval_nonce.clone();
        let mut store = PendingApprovalStore::open(ctx.store_path.clone()).unwrap();
        store
            .insert(entry, timefmt::now_unix_ms().unwrap())
            .unwrap();
        nonce
    }

    /// The approve a freshly loaded page sends: the view digest of the entry
    /// the store holds for `nonce` now, or none when no digest exists (an
    /// absent, unreadable or inconsistent entry).
    fn approve_shown(ctx: &DecisionContext, nonce: impl Into<String>) -> Decision {
        let nonce = nonce.into();
        let shown_view_digest = PendingApprovalStore::open(ctx.store_path.clone())
            .ok()
            .and_then(|store| {
                store
                    .get(&nonce)
                    .and_then(|entry| approval_view_digest(entry, &ctx.context.binding()).ok())
            });
        Decision::Approve {
            nonce,
            shown_view_digest,
        }
    }

    fn payment_entry(ttl_ms: u64) -> PendingApproval {
        fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            2_500_000,
            None,
            100,
            1_234_567,
            uid(),
            ttl_ms,
        )
    }

    /// A payment entry stamped with a `process_uid` that can never equal the
    /// test host's real uid, simulating an entry parked by a different OS
    /// user's agent process.
    fn foreign_payment_entry(ttl_ms: u64) -> PendingApproval {
        fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            2_500_000,
            None,
            100,
            1_234_567,
            "99999999".to_owned(),
            ttl_ms,
        )
    }

    #[test]
    fn entry_outcomes_follow_the_failure_variant() {
        use stellar_agent_core::ApprovalFailure as F;
        type Expected = fn(&Outcome) -> bool;
        let detail = || "plain diagnostic".to_owned();
        let cases: [(F, Expected); 9] = [
            (F::UserMismatch { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::UserMismatch)
            }),
            (F::Expired { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::Expired)
            }),
            (F::NotFound { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::NotFound)
            }),
            (F::AlreadyAttested { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::PresenceRefused { .. })
            }),
            (F::BindingMismatch { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::BindingMismatch)
            }),
            (F::WrongKind { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::WrongKind)
            }),
            (F::Rejected { detail: detail() }, |outcome| {
                matches!(
                    outcome,
                    Outcome::AlreadyResolved {
                        consent: ConsentState::NotSettled
                    }
                )
            }),
            (F::Consumed { detail: detail() }, |outcome| {
                matches!(
                    outcome,
                    Outcome::AlreadyResolved {
                        consent: ConsentState::NotSettled
                    }
                )
            }),
            (F::EntryInconsistent { detail: detail() }, |outcome| {
                matches!(outcome, Outcome::Inconsistent)
            }),
        ];
        for (failure, expected) in cases {
            let error = WalletError::Approval(failure);
            assert_eq!(error.message(), "plain diagnostic");
            assert!(expected(&entry_outcome(&error)), "{error:?}");
        }
    }

    #[test]
    fn entry_outcomes_ignore_message_tokens() {
        for code in [
            "approval.user_mismatch",
            "approval.expired",
            "approval.not_found",
            "approval.already_attested",
            "approval.binding_mismatch",
            "approval.wrong_kind",
            "approval.rejected",
            "approval.consumed",
            "approval.entry_inconsistent",
        ] {
            let unrelated =
                WalletError::Internal(stellar_agent_core::InternalError::UnexpectedState {
                    detail: format!("unrelated diagnostic contains {code}: quoted text"),
                });
            assert!(matches!(entry_outcome(&unrelated), Outcome::Unavailable));
        }
    }

    /// An entry whose stored digest is not its envelope's is refused as
    /// inconsistent: nothing is attested and the entry stays pending.
    #[test]
    #[serial]
    fn approve_inconsistent_entry_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("inconsistent");
        let mut entry = payment_entry(DEFAULT_TTL_MS);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *envelope_xdr_b64 = fixtures::payment_envelope(SOURCE_G, SOURCE_G, "XLM", 9, None, 100, 1);
        let nonce = insert(&fx.ctx, entry);
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Inconsistent);
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
    }

    #[test]
    #[serial]
    fn approve_payment_mints_verifiable_attestation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("payment");
        let entry = payment_entry(DEFAULT_TTL_MS);
        let process_uid = entry.process_uid.clone();
        let envelope_sha256_hex = match &entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_sha256_hex,
                ..
            } => envelope_sha256_hex.clone(),
            _ => unreachable!(),
        };
        let attested = entry.clone();
        let nonce = insert(&fx.ctx, entry);

        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(
            outcome,
            Outcome::Attested {
                attestation: None,
                expires_at_unix_ms: attested.expires_at_unix_ms,
            }
        );

        // Independently verify the recorded blob against the attestation key.
        let sha = decode_sha256_hex(&envelope_sha256_hex).unwrap();
        let expected = compute_attestation_v4(
            &fx.raw_key,
            &fx.ctx.context.binding(),
            &nonce,
            &sha,
            &process_uid,
            &attested.attested_lifetime(),
            &AttestedApprover::Local,
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let persisted = store.get(&nonce).unwrap();
        let blob = persisted.decoded_attestation_blob().unwrap();
        assert_eq!(blob, expected);
        assert!(persisted.attested_approver == Some(AttestedApprover::Local));
        assert!(verify_attestation(
            &fx.raw_key,
            &fx.ctx.context.binding(),
            &nonce,
            &sha,
            &process_uid,
            &persisted.attestation_scope().unwrap(),
            &blob
        ));
    }

    /// An attestation key equal to the profile's owner public key in the
    /// older form is refused. The decision is unavailable, nothing is
    /// attested, and the `warn` line carries the owner code without the raw
    /// value.
    #[test]
    #[serial]
    fn approve_refuses_an_attestation_key_equal_to_the_owner_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("owner");
        let owner = KeyringEntryRef::default_owner_key("ui-test");
        let older_form = URL_SAFE_NO_PAD.encode(fx.raw_key);
        KeyringEntry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&older_form)
            .unwrap();
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));

        let mut outcome = None;
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            outcome = Some(apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                RequestIdentity::Local,
            ));
        });
        assert!(
            matches!(outcome, Some(Outcome::Unavailable)),
            "expected Unavailable, got {outcome:?}"
        );
        assert!(!logs.contains(&older_form), "the raw value is never logged");
        assert!(logs.contains("WARN"), "{logs}");
        assert!(
            logs.contains("validation.key_matches_owner_public_key"),
            "{logs}"
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).expect("the entry stays");
        assert!(entry.attestation_blob_b64.is_none(), "nothing is attested");
    }

    /// An attestation key read refusal logs the closed missing cause, never
    /// the keyring service, for a missing entry and for an absent store.
    #[test]
    #[serial]
    fn attestation_key_refusals_hold_no_coordinate() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("credmarker7");
        let coordinate = fx.ctx.attestation_key_entry_ref.clone();
        let entry = KeyringEntry::new(&coordinate.service, &coordinate.account).unwrap();
        entry.delete_credential().unwrap();
        let approve = |nonce: &str| {
            let mut outcome = None;
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                outcome = Some(apply_decision(
                    &fx.ctx,
                    approve_shown(&fx.ctx, nonce),
                    RequestIdentity::Local,
                ));
            });
            assert!(
                matches!(outcome, Some(Outcome::Unavailable)),
                "expected Unavailable, got {outcome:?}"
            );
            logs
        };

        let logs = approve(&insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS)));
        assert!(
            logs.contains("approve: attestation key load failed"),
            "{logs}"
        );
        assert!(
            logs.contains("the configured keyring entry must exist"),
            "{logs}"
        );
        assert!(!logs.contains("credmarker7"), "{logs}");

        entry.set_password("placeholder").unwrap();
        entry
            .as_any()
            .downcast_ref::<keyring_core::mock::Cred>()
            .expect("mock credential")
            .set_error(keyring_core::Error::NoDefaultStore);
        let logs = approve(&insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS)));
        assert!(
            logs.contains("approve: attestation key load failed"),
            "{logs}"
        );
        assert!(
            logs.contains("a platform keychain must be available for this session"),
            "{logs}"
        );
        assert!(!logs.contains("credmarker7"), "{logs}");
    }

    /// Every presence code maps to its own code and the exact core message,
    /// and no other approval failure is a presence refusal.
    #[test]
    fn presence_refusals_carry_the_core_code_and_message() {
        use stellar_agent_core::ApprovalFailure as F;
        for failure in [
            F::PresenceRequired,
            F::PresenceInvalid,
            F::PresenceChanged,
            F::PresenceExpired,
            F::PresenceConsumed,
            F::PresencePolicyUnavailable,
            F::PresenceBrowserRequired,
            F::PresenceUnavailable,
            F::PresenceCanceled,
            F::PresenceRemoteUnsupported,
            F::ListenerPolicyStale,
            F::OriginSignedRemote,
        ] {
            let expected = Outcome::PresenceRefused {
                code: failure.code(),
                message: Box::leak(failure.to_string().into_boxed_str()),
            };
            assert_eq!(
                presence_refusal(&WalletError::Approval(failure)),
                Some(expected)
            );
        }
        assert_eq!(
            presence_refusal(&WalletError::Approval(F::UserMismatch {
                detail: "x".to_owned()
            })),
            None
        );
    }

    /// A local approve without verified presence refuses before opening
    /// the store; neither an attestation nor a row is persisted.
    #[test]
    #[serial]
    fn a_local_mainnet_approve_is_refused_and_records_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("payment-mainnet");
        fx.ctx.context = stellar_agent_core::approval::ApprovalContext::from_profile(
            "ui-test",
            &stellar_agent_core::profile::Profile::builder_mainnet(
                "https://rpc.example.invalid",
                "svc",
                "default",
                "nonce",
                "default",
            )
            .build(),
        );
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));

        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(
            outcome,
            Outcome::PresenceRefused {
                code: "approval.presence_required",
                message: "Protected consent requires a verified assertion from an approval \
                          credential in the owner-signed policy; use the local passkey approval page.",
            }
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).expect("the entry stays");
        assert!(entry.attestation_blob_b64.is_none());
        assert!(entry.attested_approver.is_none());
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 0);
    }

    #[test]
    #[serial]
    fn approve_claim_mints_attestation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("claim");
        let entry = fixtures::claim_pending(
            SOURCE_G,
            [0x0a; 32],
            Some(("XLM", 500)),
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = insert(&fx.ctx, entry);
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert!(matches!(
            outcome,
            Outcome::Attested {
                attestation: None,
                ..
            }
        ));
    }

    fn toolset_gate_entry() -> PendingApproval {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    #[serial]
    fn approve_toolset_gate_consumes_entry_and_answers_the_grant() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("toolset");
        let nonce = insert(&fx.ctx, toolset_gate_entry());
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::GrantActive);
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(store.get(&nonce).is_none(), "gate entry must be consumed");
    }

    /// When the entry cannot be removed after the grant is stored, the owner can
    /// approve again. The second grant replaces the first under the entry's
    /// nonce. An older grant with a random ID stands beside it until one
    /// revocation of the toolset removes both.
    #[test]
    #[serial]
    fn a_repeated_toolset_approval_leaves_one_grant() {
        use stellar_agent_core::approval::store::persist_test_seam::{PersistCall, fail_call};
        use stellar_agent_core::approval::{GrantQuery, ToolsetGrantStore};
        use stellar_agent_core::timefmt::{MockClock, now_unix_ms, test_clock};
        const APPROVAL_STEP_MS: u64 = 1_000;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("toolset-twice");
        let nonce = insert(&fx.ctx, toolset_gate_entry());
        fail_call(
            &fx.ctx.store_path,
            PersistCall::Rename,
            std::io::ErrorKind::PermissionDenied,
        );
        let ApprovalKind::ToolsetFirstInvokeGate {
            toolset_name,
            install_id,
            package_version,
            package_shasum,
            capability,
            destination,
            asset,
            amount_min_stroops,
            amount_max_stroops,
        } = toolset_gate_entry().kind
        else {
            panic!("a toolset request");
        };
        let start = now_unix_ms().unwrap();
        let path = fx.ctx.grant_store_path_override.clone().unwrap();
        let binding = fx.ctx.context.binding();
        let older = stellar_agent_toolsets_runtime::record_first_invoke_grant(
            binding.profile_name,
            &fixtures::approval_nonce(),
            &toolset_name,
            &install_id,
            &package_version,
            &package_shasum,
            &capability,
            SOURCE_G,
            &asset,
            amount_min_stroops,
            amount_max_stroops,
            &uid(),
            start,
            &fx.raw_key,
            &binding,
            Some(path.clone()),
        )
        .unwrap();
        for (approval, entry_left) in [(1, true), (2, false)] {
            let now = start + approval * APPROVAL_STEP_MS;
            let _clock = test_clock::install(Arc::new(MockClock::new(move || Ok(now))));
            let outcome = apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                RequestIdentity::Local,
            );
            assert_eq!(outcome, Outcome::GrantActive);
            let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
            assert_eq!(store.get(&nonce).is_some(), entry_left);
        }
        let second = start + 2 * APPROVAL_STEP_MS;
        let mut grants = ToolsetGrantStore::open(path, second).unwrap();
        assert_eq!(grants.len(), 2);
        let query = |destination| GrantQuery {
            toolset_name: &toolset_name,
            install_id: &install_id,
            package_version: &package_version,
            package_shasum: &package_shasum,
            capability: &capability,
            destination,
            asset: &asset,
            amount_stroops: amount_max_stroops,
            now_unix_ms: second,
            not_before_unix_ms: start,
        };
        let authorizing = |grants: &ToolsetGrantStore, destination| {
            grants
                .find_matching(&query(destination), &fx.raw_key, &binding)
                .cloned()
        };
        assert_eq!(authorizing(&grants, SOURCE_G).as_ref(), Some(&older));
        let renewed = authorizing(&grants, &destination).unwrap();
        assert_eq!(renewed.grant_id, nonce);
        assert_eq!(
            renewed.expires_at_unix_ms,
            older.expires_at_unix_ms + 2 * APPROVAL_STEP_MS,
            "the lifetime of the second approval"
        );
        assert_eq!(grants.revoke_toolset(&toolset_name).unwrap(), 2);
        assert_eq!(authorizing(&grants, SOURCE_G), None);
        assert_eq!(authorizing(&grants, &destination), None);
    }

    #[test]
    #[serial]
    fn approve_trustline_clawback_opt_in_attests_without_blob() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("trustline");
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            "Test SDF Network ; September 2015".to_owned(),
            "USDC".to_owned(),
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = insert(&fx.ctx, entry);
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert!(matches!(
            outcome,
            Outcome::Attested {
                attestation: None,
                ..
            }
        ));
    }

    #[test]
    #[serial]
    fn approve_sign_with_passkey_is_wrong_kind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("passkey");
        let entry = PendingApproval::new_passkey_pending(
            [0x01u8; 32],
            vec![0u8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x02u8; 32],
            "localhost".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = insert(&fx.ctx, entry);
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::WrongKind);
    }

    #[test]
    #[serial]
    fn approve_expired_entry_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("expired");
        let entry = payment_entry(1);
        let nonce = insert(&fx.ctx, entry);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Expired);
    }

    #[test]
    #[serial]
    fn approve_unknown_nonce_is_not_found() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("missing");
        // Open once so the store file exists but is empty.
        let _ = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, "AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::NotFound);
    }

    #[test]
    #[serial]
    fn approve_already_attested_rule_reshows_blob() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("reshow");
        let mut entry = fixtures::rule_proposal_pending();
        entry.process_uid = uid();
        let nonce = insert(&fx.ctx, entry);
        let first = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        let first_blob = match first {
            Outcome::Attested {
                attestation: Some(b),
                ..
            } => b,
            other => panic!("expected Attested, got {other:?}"),
        };
        let second = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert_eq!(
            second,
            Outcome::AlreadyResolved {
                consent: ConsentState::SettledWithAttestation(first_blob)
            }
        );
    }

    /// A stored payment summary whose destination fails its checksum is an
    /// ordinary entry: approving it refuses with `approval.entry_inconsistent`
    /// and changes nothing, and rejecting it writes the tombstone.
    #[test]
    #[serial]
    fn a_refused_destination_refuses_approval_and_accepts_rejection() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("refused-destination");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let bad = format!("{}A", &DEST_G[..55]);
        let text = std::fs::read_to_string(&fx.ctx.store_path).unwrap();
        let line = format!("summary_to = \"{DEST_G}\"");
        assert_eq!(text.matches(&line).count(), 1);
        let edited = text.replace(&line, &format!("summary_to = \"{bad}\""));
        std::fs::write(&fx.ctx.store_path, &edited).unwrap();

        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Inconsistent);
        assert_eq!(std::fs::read_to_string(&fx.ctx.store_path).unwrap(), edited);

        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Rejected);
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(matches!(
            store.get(&nonce).unwrap().kind,
            ApprovalKind::Rejected { .. }
        ));
    }

    #[test]
    #[serial]
    fn reject_creates_tombstone_and_is_idempotent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("reject");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Rejected);

        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).expect("tombstone present");
        assert!(matches!(entry.kind, ApprovalKind::Rejected { .. }));
        drop(store);

        // Second reject is idempotent.
        let again = apply_decision(&fx.ctx, Decision::Reject { nonce }, RequestIdentity::Local);
        assert_eq!(
            again,
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled
            }
        );
    }

    #[test]
    #[serial]
    fn approve_rejected_tombstone_is_already_resolved_not_panic() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("reject-then-approve");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        assert_eq!(
            apply_decision(
                &fx.ctx,
                Decision::Reject {
                    nonce: nonce.clone()
                },
                RequestIdentity::Local
            ),
            Outcome::Rejected
        );
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert_eq!(
            outcome,
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled
            }
        );
    }

    /// A page opened before the request was resolved answers the entry's
    /// outcome when the entry has a payment recovery binding.
    #[test]
    #[serial]
    fn approve_after_a_bound_payment_was_resolved_names_the_outcome() {
        type Resolve = fn(&DecisionContext, &str);
        let resolved = Outcome::AlreadyResolved {
            consent: ConsentState::NotSettled,
        };
        let cases: [(&str, Resolve, Outcome); 3] = [
            (
                "bound-rejected",
                |ctx, nonce| {
                    let nonce = nonce.to_owned();
                    let reject = Decision::Reject { nonce };
                    assert_eq!(
                        apply_decision(ctx, reject, RequestIdentity::Local),
                        Outcome::Rejected
                    );
                },
                resolved.clone(),
            ),
            (
                "bound-consumed",
                |ctx, nonce| {
                    let mut store = PendingApprovalStore::open(ctx.store_path.clone()).unwrap();
                    assert!(
                        store
                            .consume(nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                            .unwrap()
                    );
                },
                resolved,
            ),
            (
                "bound-payload-missing",
                |ctx, _| {
                    let body = std::fs::read_to_string(&ctx.store_path).unwrap();
                    let bindings = body.find("[[payment_recovery]]").unwrap();
                    std::fs::write(&ctx.store_path, &body[bindings..]).unwrap();
                },
                Outcome::Inconsistent,
            ),
        ];
        let policy_fixture = ProtectedConsentFixture::new("bound-payment");
        let policy = policy_fixture.current_policy();
        for (tag, resolve, expected) in cases {
            let fx = fixture(tag);
            let entry = payment_entry(DEFAULT_TTL_MS);
            let nonce = entry.approval_nonce.clone();
            let created = entry.created_at_unix_ms;
            let mut store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
            store
                .bind_payment(
                    PaymentRecoveryContext {
                        profile: &fx.ctx.context.profile_name,
                        chain: Caip2::Testnet,
                        requirements: fx.ctx.context.requirements(),
                        policy: &policy,
                        operation: None,
                    },
                    entry,
                    created,
                )
                .unwrap();
            drop(store);
            let shown = approve_shown(&fx.ctx, nonce.clone());

            resolve(&fx.ctx, &nonce);

            assert_eq!(
                apply_decision(&fx.ctx, shown, RequestIdentity::Local),
                expected,
                "{tag}"
            );
        }
    }

    #[test]
    #[serial]
    fn reject_unknown_nonce_is_already_resolved() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("reject-missing");
        let _ = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: "BBBBBBBBBBBBBBBBBBBBBB".to_owned(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(
            outcome,
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled
            }
        );
    }

    #[test]
    #[serial]
    fn approve_foreign_process_uid_is_user_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("approve-mismatch");
        let nonce = insert(&fx.ctx, foreign_payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::UserMismatch);

        // The entry must be untouched: no attestation was minted for a caller
        // whose OS identity does not match the entry's.
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
    }

    #[test]
    #[serial]
    fn reject_foreign_process_uid_is_user_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("reject-mismatch");
        let nonce = insert(&fx.ctx, foreign_payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::UserMismatch);

        // A reject requires the requester to be authorized for the entry: the
        // entry was NOT turned into a `Rejected` tombstone.
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).unwrap();
        assert!(
            !matches!(entry.kind, ApprovalKind::Rejected { .. }),
            "a foreign-uid caller must not be able to reject this entry"
        );
    }

    /// `open_store`'s non-`WriterLocked` error arm (a genuinely corrupt store
    /// file, not lock contention) maps to `Outcome::Unavailable`, distinct
    /// from the `WriterLocked` -> `Outcome::Busy` path exercised elsewhere.
    #[test]
    #[serial]
    fn approve_with_corrupt_store_file_is_unavailable_not_busy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("corrupt-store");
        std::fs::write(&fx.ctx.store_path, b"this is not valid toml {{{").unwrap();
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, "AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
    }

    #[test]
    #[serial]
    fn reject_with_corrupt_store_file_is_unavailable_not_busy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("corrupt-store-reject");
        std::fs::write(&fx.ctx.store_path, b"this is not valid toml {{{").unwrap();
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
    }
    #[test]
    #[serial]
    fn approve_refuses_another_chain_with_binding_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("binding-mismatch");
        let definition = stellar_agent_core::approval::ContextRuleProposalSnapshot::new(
            stellar_agent_core::approval::RuleProposalContextType::Default,
            "rule".to_owned(),
            None,
            vec![stellar_agent_core::approval::RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let entry = stellar_agent_core::approval::PendingApproval::new_rule_proposal_pending(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "Public Global Stellar Network ; September 2015".to_owned(),
            "stellar:mainnet".to_owned(),
            definition,
            "rule".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = insert(&fx.ctx, entry);
        assert_eq!(
            apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                RequestIdentity::Local
            ),
            Outcome::BindingMismatch
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
    }

    // ── Decisions take effect only after their rows ──────────────────────────

    use stellar_agent_core::audit_log::{TipAnchor, TipAnchorStore, TipAnchorStoreError};

    /// An in-process anchor store, so a test writer refuses an append on a log
    /// rolled back underneath it.
    type MemAnchorState = (
        Option<TipAnchor>,
        u64,
        std::collections::BTreeMap<u64, stellar_agent_core::audit_log::OutboxState>,
        Option<stellar_agent_core::audit_log::tip_anchor::CarrierRecord>,
    );

    #[derive(Debug, Default)]
    struct MemAnchor(Mutex<MemAnchorState>);

    impl TipAnchorStore for MemAnchor {
        fn reads_audit_key(&self) -> bool {
            false
        }
        fn load_carrier_record(
            &self,
        ) -> Result<
            Option<stellar_agent_core::audit_log::tip_anchor::CarrierRecord>,
            TipAnchorStoreError,
        > {
            Ok(self.0.lock().unwrap().3.clone())
        }
        fn store_carrier_record(
            &self,
            record: &stellar_agent_core::audit_log::tip_anchor::CarrierRecord,
        ) -> Result<(), TipAnchorStoreError> {
            self.0.lock().unwrap().3 = Some(record.clone());
            Ok(())
        }

        fn load_outbox_state(
            &self,
            generation: u64,
        ) -> Result<Option<stellar_agent_core::audit_log::OutboxState>, TipAnchorStoreError>
        {
            Ok(self.0.lock().unwrap().2.get(&generation).cloned())
        }
        fn store_outbox_state(
            &self,
            generation: u64,
            state: &stellar_agent_core::audit_log::OutboxState,
        ) -> Result<(), TipAnchorStoreError> {
            self.0.lock().unwrap().2.insert(generation, state.clone());
            Ok(())
        }

        fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError> {
            Ok(self.0.lock().unwrap().0.clone())
        }

        fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .0
                .as_ref()
                .map(TipAnchor::to_keyring_value))
        }

        fn store_anchor(&self, anchor: &TipAnchor) -> Result<(), TipAnchorStoreError> {
            self.0.lock().unwrap().0 = Some(anchor.clone());
            Ok(())
        }

        fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError> {
            let mut state = self.0.lock().unwrap();
            state.1 += 1;
            Ok(state.1)
        }

        fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError> {
            Ok(Some(self.0.lock().unwrap().1))
        }
    }

    fn audit_path(fx: &Fixture) -> std::path::PathBuf {
        fx.ctx.store_path.parent().unwrap().join("audit.log")
    }

    fn rows_of_kind(path: &std::path::Path, kind: &str) -> usize {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(&format!(r#""kind":"{kind}""#)))
            .count()
    }

    fn poison(writer: &Arc<Mutex<AuditWriter>>) {
        let held = Arc::clone(writer);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the audit writer mutex");
        })
        .join();
        assert!(writer_is_poisoned(writer));
    }

    fn writer_is_poisoned(writer: &Arc<Mutex<AuditWriter>>) -> bool {
        writer.lock().is_err()
    }

    /// Replaces the fixture's writer with an anchored one over a log that is
    /// then rolled back, so every append refuses.
    fn refusing_writer(fx: &mut Fixture) {
        let path = fx.ctx.store_path.parent().unwrap().join("anchored.log");
        let mut writer = AuditWriter::open_with_tip_anchor(
            path.clone(),
            None,
            Arc::new(MemAnchor::default()) as Arc<dyn TipAnchorStore>,
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
        .unwrap();
        writer
            .write_entry(AuditEntry::new_approval_rejected(
                "PaymentSimulated",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "serve",
                "seed-row",
            ))
            .unwrap();
        std::fs::write(&path, b"").unwrap();
        fx.ctx.row_sink = shared_writer(Arc::new(Mutex::new(writer)));
    }

    fn still_pending(fx: &Fixture, nonce: &str) -> bool {
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(nonce).expect("the entry stays");
        matches!(entry.kind, ApprovalKind::PaymentSimulated { .. })
            && entry.attestation_blob_b64.is_none()
    }

    const AUDIT_KEY: [u8; 32] = [0x24; 32];

    /// Opens a keyed, anchored log at `path`.
    fn open_anchored(
        path: &std::path::Path,
        anchor: &Arc<MemAnchor>,
    ) -> Result<AuditWriter, stellar_agent_core::audit_log::WriterError> {
        AuditWriter::open_with_tip_anchor(
            path.to_path_buf(),
            Some(AUDIT_KEY.into()),
            Arc::clone(anchor) as Arc<dyn TipAnchorStore>,
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
    }

    /// A sink that opens the log at `path` for each decision.
    fn anchored_sink(path: &std::path::Path, anchor: &Arc<MemAnchor>) -> OperatorRowSinkSource {
        let (path, anchor) = (path.to_path_buf(), Arc::clone(anchor));
        Arc::new(move || {
            let writer = open_anchored(&path, &anchor).unwrap();
            Ok(OperatorRowSink::Writer(Arc::new(Mutex::new(writer))))
        })
    }

    /// A fixture whose decisions queue their rows in the keyed outbox of a
    /// held log, with the path of that log and the outbox. The last value
    /// keeps the holder, the storage home and the sandbox alive.
    fn queueing_fixture(
        tag: &str,
    ) -> (
        Fixture,
        std::path::PathBuf,
        stellar_agent_core::audit_log::AuditOutbox,
        impl Sized,
    ) {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture(tag);
        let path = fx.ctx.store_path.parent().unwrap().join("held.log");
        let anchor = Arc::new(MemAnchor::default());
        let holder = open_anchored(&path, &anchor).unwrap();
        let outbox = stellar_agent_core::audit_log::AuditOutbox::for_log_keyed(
            &path,
            anchor,
            AUDIT_KEY.into(),
        );
        let sink = outbox.clone();
        fx.ctx.row_sink = Arc::new(move || Ok(OperatorRowSink::Outbox(sink.clone())));
        (fx, path, outbox, (holder, home, sandbox))
    }

    /// A decision holds the log only while it decides: another writer opens it
    /// after an approve, a reject and a refused reject, and not during one.
    #[test]
    #[serial]
    fn another_writer_opens_the_log_after_every_decision() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("free-log");
        allow(&fx, &[credential_id(1)]);
        enroll(&fx, &credential_id(1));
        let path = fx.ctx.store_path.parent().unwrap().join("free.log");
        let anchor = Arc::new(MemAnchor::default());
        fx.ctx.row_sink = anchored_sink(&path, &anchor);

        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let approve = approve_shown(&fx.ctx, nonce);
        let outcome = apply_decision(&fx.ctx, approve, RequestIdentity::Local);
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        drop(open_anchored(&path, &anchor).expect("the approve releases the log"));

        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(&fx.ctx, Decision::Reject { nonce }, RequestIdentity::Local);
        assert_eq!(outcome, Outcome::Rejected);
        drop(open_anchored(&path, &anchor).expect("the reject releases the log"));

        // The reject refuses while it holds its sink: the authorization ends
        // after the row is prepared.
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let remote = remote_requester(&fx, &credential_id(1), &nonce);
        let (profiles, credentials) = (profile_dir(&fx), credentials_path(&fx));
        let held = std::rc::Rc::new(std::cell::Cell::new(false));
        let (hook_held, hook_path, hook_anchor) =
            (std::rc::Rc::clone(&held), path.clone(), Arc::clone(&anchor));
        wait_hook::install(wait_hook::Wait::AuditSink, move || {
            hook_held.set(matches!(
                open_anchored(&hook_path, &hook_anchor),
                Err(stellar_agent_core::audit_log::WriterError::FileLocked)
            ));
            revoke_first_credential(&profiles, &credentials, "enrollment");
        });
        let refused = Decision::Reject {
            nonce: nonce.clone(),
        };
        assert_eq!(
            apply_decision(&fx.ctx, refused, remote),
            Outcome::Unauthorized
        );
        assert!(held.get(), "the refused decision held the log");
        assert!(still_pending(&fx, &nonce));
        drop(open_anchored(&path, &anchor).expect("the refused reject releases the log"));
        assert_eq!(rows_of_kind(&path, "approval_attested"), 1);
        assert_eq!(rows_of_kind(&path, "approval_rejected"), 1);
    }

    /// Beside a draining holder whose outbox is full, no decision takes
    /// effect: the entry stays pending without attestation, grant or tombstone.
    #[test]
    #[serial]
    fn a_full_outbox_refuses_every_decision() {
        use stellar_agent_core::audit_log::outbox::{MAX_OUTBOX_ROWS, inspect_outbox};

        let (fx, path, outbox, _guards) = queueing_fixture("full-outbox");
        for _ in 0..MAX_OUTBOX_ROWS {
            outbox
                .append(&AuditEntry::new_approval_rejected(
                    "PaymentSimulated",
                    "AAAAAAAAAAAAAAAAAAAAAA",
                    "serve",
                    "queued-row",
                ))
                .unwrap();
        }
        let queued = std::fs::read(outbox.path()).unwrap();

        let payment = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let approve = approve_shown(&fx.ctx, payment.clone());
        assert_eq!(
            apply_decision(&fx.ctx, approve, RequestIdentity::Local),
            Outcome::Unavailable
        );
        assert!(still_pending(&fx, &payment), "no attestation");

        let (_, gate) = every_inbox_kind()
            .into_iter()
            .find(|(kind, _)| *kind == "ToolsetFirstInvokeGate")
            .unwrap();
        let gate = insert(&fx.ctx, gate);
        let approve = approve_shown(&fx.ctx, gate.clone());
        assert_eq!(
            apply_decision(&fx.ctx, approve, RequestIdentity::Local),
            Outcome::Unavailable
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        assert!(
            matches!(
                store.get(&gate).expect("the gate entry stays").kind,
                ApprovalKind::ToolsetFirstInvokeGate { .. }
            ),
            "the gate entry stays pending"
        );
        drop(store);
        assert!(
            !fx.ctx.grant_store_path_override.as_ref().unwrap().exists(),
            "no grant"
        );

        let reject = Decision::Reject {
            nonce: payment.clone(),
        };
        assert_eq!(
            apply_decision(&fx.ctx, reject, RequestIdentity::Local),
            Outcome::Unavailable
        );
        assert!(still_pending(&fx, &payment), "no tombstone");
        assert_eq!(std::fs::read(outbox.path()).unwrap(), queued);
        assert_eq!(inspect_outbox(&path).unwrap().pending, MAX_OUTBOX_ROWS);
    }

    /// A log that gives no sink refuses the approve and the reject: the entry
    /// stays pending.
    #[test]
    #[serial]
    fn a_refused_sink_refuses_every_decision() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("refused-sink");
        fx.ctx.row_sink = Arc::new(|| {
            Err(stellar_agent_core::audit_log::audit_writer_refusal(
                "ui-test",
                &stellar_agent_core::audit_log::WriterError::FileLocked,
            ))
        });
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let reject = Decision::Reject {
            nonce: nonce.clone(),
        };
        for decision in [approve_shown(&fx.ctx, nonce.clone()), reject] {
            let outcome = apply_decision(&fx.ctx, decision, RequestIdentity::Local);
            assert_eq!(outcome, Outcome::Unavailable);
            assert!(still_pending(&fx, &nonce));
        }
    }

    /// A reject whose row fails at the write, after a successful prepare,
    /// leaves the entry pending. The next reject takes effect.
    #[test]
    #[serial]
    fn a_failed_row_write_refuses_the_reject() {
        let (fx, _, outbox, _guards) = queueing_fixture("failed-write");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let reject = || {
            let nonce = nonce.clone();
            apply_decision(&fx.ctx, Decision::Reject { nonce }, RequestIdentity::Local)
        };
        stellar_agent_core::audit_log::outbox::test_seam::arm_partial_write(outbox.path(), 5);
        assert_eq!(reject(), Outcome::Unavailable);
        assert!(still_pending(&fx, &nonce));
        assert_eq!(reject(), Outcome::Rejected, "the write alone failed");
    }

    /// The rejection revalidates only after the queued row is durable and the outbox is empty.
    #[test]
    #[serial]
    fn reject_drains_the_outbox_before_revalidation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::test_helpers::verified_audit_entries_from_path;
        use stellar_agent_core::audit_log::{AuditOutbox, BindingHistory, inspect_outbox};

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("reject-drain");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let path = fx.ctx.store_path.parent().unwrap().join("draining.log");
        let anchor = Arc::new(MemAnchor::default()) as Arc<dyn TipAnchorStore>;
        let writer = AuditWriter::open_with_tip_anchor(
            path.clone(),
            None,
            Arc::clone(&anchor),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        fx.ctx.row_sink = shared_writer(Arc::new(Mutex::new(writer)));
        let outbox = AuditOutbox::for_log(&path, anchor);
        outbox
            .append(&AuditEntry::new_approval_attested(
                "PaymentSimulated",
                "stellar_pay_commit",
                None,
                "AAAAAAAAAAAAAAAAAAAAAA",
                "serve",
                "queued-consent",
            ))
            .unwrap();
        assert_eq!(inspect_outbox(&path).unwrap().pending, 1);
        assert_eq!(rows_of_kind(&path, "approval_rejected"), 0);

        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook_fired = std::rc::Rc::clone(&fired);
        let hook_path = path.clone();
        wait_hook::install(wait_hook::Wait::AuditSink, move || {
            hook_fired.set(true);
            assert_eq!(inspect_outbox(&hook_path).unwrap().pending, 0);
            let rows = verified_audit_entries_from_path(&hook_path);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].request_id, "queued-consent");
        });
        assert_eq!(
            apply_decision(
                &fx.ctx,
                Decision::Reject {
                    nonce: nonce.clone(),
                },
                RequestIdentity::Local,
            ),
            Outcome::Rejected
        );
        assert!(fired.get());
        assert_eq!(inspect_outbox(&path).unwrap().pending, 0);
        let rows = verified_audit_entries_from_path(&path);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].request_id, "queued-consent");
        assert_eq!(rows_of_kind(&path, "approval_attested"), 1);
        assert_eq!(rows_of_kind(&path, "approval_rejected"), 1);
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).unwrap();
        assert!(matches!(entry.kind, ApprovalKind::Rejected { .. }));
        assert!(entry.attestation_blob_b64.is_none());
    }

    /// Another handle attests the entry after the inbox validated it and
    /// before it attests: the inbox answers as approved and writes no row.
    #[test]
    #[serial]
    fn approving_an_entry_attested_by_another_handle_answers_approved_with_no_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let store_path = Arc::new(Mutex::new(None::<std::path::PathBuf>));
        let nonce_slot = Arc::new(Mutex::new(None::<String>));
        let hook = {
            let fired = Arc::clone(&fired);
            let store_path = Arc::clone(&store_path);
            let nonce_slot = Arc::clone(&nonce_slot);
            Arc::new(move || {
                let (Some(path), Some(nonce)) = (
                    store_path.lock().unwrap().clone(),
                    nonce_slot.lock().unwrap().clone(),
                ) else {
                    return;
                };
                if fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let mut other = PendingApprovalStore::open(path).unwrap();
                other
                    .record_attestation(&nonce, [0x01; 32], AttestedApprover::Local)
                    .unwrap();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                "stellar-agent-attestation-ui-raced",
                "default",
                hook,
            ),
        ])
        .unwrap();
        let fx = fixture("raced");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        *store_path.lock().unwrap() = Some(fx.ctx.store_path.clone());
        *nonce_slot.lock().unwrap() = Some(nonce.clone());

        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "the other handle attested between validation and the attest"
        );
        assert_eq!(
            outcome,
            Outcome::AlreadyResolved {
                consent: ConsentState::Settled
            }
        );
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 0);
    }

    /// Approves a payment entry that another handle resolves with `resolve`
    /// after the inbox validated it and before it attests. A read hook at the
    /// attestation key runs `resolve` once; the inbox has released the store
    /// lock by then.
    fn approve_an_entry_resolved_by_another_handle(
        tag: &str,
        resolve: fn(&mut PendingApprovalStore, &str),
    ) -> (Fixture, Outcome) {
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target = Arc::new(Mutex::new(None::<(std::path::PathBuf, String)>));
        let hook = {
            let fired = Arc::clone(&fired);
            let target = Arc::clone(&target);
            Arc::new(move || {
                let Some((path, nonce)) = target.lock().unwrap().clone() else {
                    return;
                };
                if fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let mut other = PendingApprovalStore::open(path).unwrap();
                resolve(&mut other, &nonce);
            }) as Arc<dyn Fn() + Send + Sync>
        };
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &format!("stellar-agent-attestation-ui-{tag}"),
                "default",
                hook,
            ),
        ])
        .unwrap();
        let fx = fixture(tag);
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        *target.lock().unwrap() = Some((fx.ctx.store_path.clone(), nonce.clone()));

        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce),
            RequestIdentity::Local,
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "the other handle resolved the entry between validation and the attest"
        );
        (fx, outcome)
    }

    /// A commit spends the entry after the inbox validated it: the decision is
    /// already resolved, no attestation is handed back, and no row is written.
    #[test]
    #[serial]
    fn approving_an_entry_consumed_since_validation_is_already_resolved_with_no_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (fx, outcome) =
            approve_an_entry_resolved_by_another_handle("raced-consumed", |store, nonce| {
                store
                    .record_attestation(nonce, [0x01; 32], AttestedApprover::Local)
                    .unwrap();
                store
                    .consume(
                        nonce,
                        &"ab".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                    )
                    .unwrap();
            });
        assert_eq!(
            outcome,
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled
            }
        );
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 0);
    }

    /// The operator rejects the entry from another surface after the inbox
    /// validated it.
    #[test]
    #[serial]
    fn approving_an_entry_rejected_since_validation_is_already_resolved_with_no_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (fx, outcome) =
            approve_an_entry_resolved_by_another_handle("raced-rejected", |store, nonce| {
                store
                    .reject(nonce, timefmt::now_unix_ms().unwrap(), DEFAULT_TTL_MS)
                    .unwrap();
            });
        assert_eq!(
            outcome,
            Outcome::AlreadyResolved {
                consent: ConsentState::NotSettled
            }
        );
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 0);
    }

    #[test]
    #[serial]
    fn approve_with_a_poisoned_writer_mutex_is_unavailable_and_changes_no_store() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("poison-approve");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        poison(&fx.ctx.writer_for_test());
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
        assert!(still_pending(&fx, &nonce));
    }

    #[test]
    #[serial]
    fn reject_with_a_poisoned_writer_mutex_is_unavailable_and_changes_no_store() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("poison-reject");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        poison(&fx.ctx.writer_for_test());
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
        assert!(still_pending(&fx, &nonce));
    }

    #[test]
    #[serial]
    fn a_reject_whose_row_cannot_be_written_leaves_the_entry_pending() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("reject-row-refused");
        refusing_writer(&mut fx);
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
        assert!(
            still_pending(&fx, &nonce),
            "the rejection did not take effect"
        );
    }

    #[test]
    #[serial]
    fn an_approve_whose_row_cannot_be_written_persists_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("approve-row-refused");
        refusing_writer(&mut fx);
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(outcome, Outcome::Unavailable);
        assert!(
            still_pending(&fx, &nonce),
            "the approval did not take effect"
        );
    }

    /// An approve that cannot confirm its write in the store it opened again
    /// after the key wait is not answered as approved. The next approve reads
    /// the stored attestation from the file.
    #[test]
    #[serial]
    fn an_unconfirmed_write_after_the_key_wait_refuses_the_approve() {
        use stellar_agent_core::approval::store::persist_test_seam::{PersistCall, fail_call};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("approve-unconfirmed");
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let path = fx.ctx.store_path.clone();
        wait_hook::install(wait_hook::Wait::Key, move || {
            fail_call(
                &path,
                PersistCall::OpenParentDir,
                std::io::ErrorKind::PermissionDenied,
            );
        });
        let approve = || {
            apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                RequestIdentity::Local,
            )
        };
        assert_eq!(approve(), Outcome::Unavailable);
        assert!(matches!(approve(), Outcome::AlreadyResolved { .. }));
    }

    #[test]
    #[serial]
    fn approve_and_reject_write_their_rows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("rows");
        let approved = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let rejected = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        assert!(matches!(
            apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, approved),
                RequestIdentity::Local
            ),
            Outcome::Attested { .. }
        ));
        assert_eq!(
            apply_decision(
                &fx.ctx,
                Decision::Reject { nonce: rejected },
                RequestIdentity::Local
            ),
            Outcome::Rejected
        );
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 1);
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_rejected"), 1);
    }

    fn profile_dir(fx: &Fixture) -> std::path::PathBuf {
        fx.ctx.store_path.parent().unwrap().join("profiles")
    }

    fn credentials_path(fx: &Fixture) -> std::path::PathBuf {
        fx.ctx
            .store_path
            .parent()
            .unwrap()
            .join("operator-credentials.toml")
    }

    /// Saves the fixture's profile with remote approval enabled for `ids`.
    fn allow(fx: &Fixture, ids: &[String]) {
        let mut profile = testnet_profile(ProtectionSetting::Standard);
        remote_fixture::allow("ui-test", &mut profile, &profile_dir(fx), ids);
    }

    fn enroll(fx: &Fixture, id: &str) {
        remote_fixture::enroll(&credentials_path(fx), id);
    }

    /// The remote requester of the fixture's profile and credential files.
    fn remote_requester(fx: &Fixture, id: &str, nonce: &str) -> RequestIdentity {
        let authority = RemoteApprovalAuthority::from_paths(
            "ui-test".to_owned(),
            profile_dir(fx),
            credentials_path(fx),
        )
        .unwrap();
        remote_fixture::requester(authority, id, nonce)
    }

    /// An authorized remote approval persists a version 4 attestation that
    /// names the verified credential and writes the remote consent row.
    #[test]
    #[serial]
    fn remote_approve_attests_the_verified_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("remote-approve");
        allow(&fx, &[credential_id(1)]);
        enroll(&fx, &credential_id(1));
        let entry = payment_entry(DEFAULT_TTL_MS);
        let nonce = insert(&fx.ctx, entry);
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            remote_requester(&fx, &credential_id(1), &nonce),
        );
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let record = store.get(&nonce).unwrap();
        assert_eq!(record.attestation_version, 4);
        assert!(
            record.attested_approver
                == Some(AttestedApprover::Remote {
                    credential_id_b64url: credential_id(1),
                })
        );
        assert_eq!(
            rows_of_kind(&audit_path(&fx), "approval_attested_remote"),
            1
        );
    }

    /// An authenticated remote approve on mainnet refuses as unsupported
    /// before the store or key is read and records nothing.
    /// A remote reject stays available.
    #[test]
    #[serial]
    fn a_remote_mainnet_approve_is_refused_as_unsupported() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("remote-mainnet");
        fx.ctx.context = stellar_agent_core::approval::ApprovalContext::from_profile(
            "ui-test",
            &stellar_agent_core::profile::Profile::builder_mainnet(
                "https://rpc.example.invalid",
                "svc",
                "default",
                "nonce",
                "default",
            )
            .build(),
        );
        allow(&fx, &[credential_id(1)]);
        enroll(&fx, &credential_id(1));
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            remote_requester(&fx, &credential_id(1), &nonce),
        );
        assert_eq!(
            outcome,
            Outcome::PresenceRefused {
                code: "approval.presence_remote_unsupported",
                message: "Protected consent uses the local passkey page; remote \
                          approval requires a signed approval origin.",
            }
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let entry = store.get(&nonce).expect("the entry stays");
        assert!(entry.attestation_blob_b64.is_none());
        assert_eq!(
            rows_of_kind(&audit_path(&fx), "approval_attested_remote"),
            0
        );
        drop(store);
        let outcome = apply_decision(
            &fx.ctx,
            Decision::Reject {
                nonce: nonce.clone(),
            },
            remote_requester(&fx, &credential_id(1), &nonce),
        );
        assert_eq!(outcome, Outcome::Rejected);
    }

    /// The credential is removed from the allowlist while the attestation key
    /// loads: the approval refuses after the wait, and neither the
    /// attestation nor the consent row is persisted. Removing the enrollment
    /// instead refuses the same way.
    #[test]
    #[serial]
    fn revocation_during_keyring_wait_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for revoke in ["allowlist", "enrollment"] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let fx = fixture(&format!("remote-wait-{revoke}"));
            allow(&fx, &[credential_id(1), credential_id(2)]);
            enroll(&fx, &credential_id(1));
            enroll(&fx, &credential_id(2));
            let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
            let profiles = profile_dir(&fx);
            let credentials = credentials_path(&fx);
            let fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired = std::rc::Rc::clone(&fired);
            wait_hook::install(wait_hook::Wait::Key, move || {
                hook_fired.set(true);
                revoke_first_credential(&profiles, &credentials, revoke);
            });
            let outcome = apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                remote_requester(&fx, &credential_id(1), &nonce),
            );
            assert!(fired.get());
            assert_eq!(outcome, Outcome::Unauthorized);
            assert!(still_pending(&fx, &nonce));
            assert_eq!(
                rows_of_kind(&audit_path(&fx), "approval_attested_remote"),
                0
            );

            // The credential the edit left authorized still approves.
            let outcome = apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                remote_requester(&fx, &credential_id(2), &nonce),
            );
            assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        }
    }

    /// Revokes `credential_id(1)` the way `revoke` names: by editing the
    /// profile's allowlist or by removing its enrollment.
    fn revoke_first_credential(
        profiles: &std::path::Path,
        credentials: &std::path::Path,
        revoke: &str,
    ) {
        if revoke == "allowlist" {
            let mut profile = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
                "ui-test", profiles, None,
            )
            .unwrap();
            profile
                .remote_approval
                .as_mut()
                .unwrap()
                .allowed_credentials
                .retain(|id| *id != credential_id(1));
            stellar_agent_core::profile::loader::save_to_dir("ui-test", &profile, profiles)
                .unwrap();
        } else {
            assert!(
                OperatorApprovalCredentialStore::new(credentials.to_path_buf())
                    .remove(&credential_id(1))
                    .unwrap()
            );
        }
    }

    /// The credential is revoked while the decision waits for the audit log:
    /// the approve and the reject refuse after the wait, and neither the row nor
    /// the attestation or tombstone is written. The credential the edit left
    /// authorized still decides.
    #[test]
    #[serial]
    fn revocation_while_a_decision_waits_for_the_writer_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (revoke, approve) in [
            ("allowlist", false),
            ("enrollment", false),
            ("allowlist", true),
            ("enrollment", true),
        ] {
            let case = format!("{revoke}, approve: {approve}");
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let fx = fixture(&format!("remote-writer-wait-{revoke}-{approve}"));
            allow(&fx, &[credential_id(1), credential_id(2)]);
            enroll(&fx, &credential_id(1));
            enroll(&fx, &credential_id(2));
            let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
            let row = audit_event_kind(Some(&credential_id(1)), approve);
            let decide = |id: &str| {
                let decision = if approve {
                    approve_shown(&fx.ctx, nonce.clone())
                } else {
                    Decision::Reject {
                        nonce: nonce.clone(),
                    }
                };
                apply_decision(&fx.ctx, decision, remote_requester(&fx, id, &nonce))
            };
            let profiles = profile_dir(&fx);
            let credentials = credentials_path(&fx);
            let fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired = std::rc::Rc::clone(&fired);
            wait_hook::install(wait_hook::Wait::AuditSink, move || {
                hook_fired.set(true);
                revoke_first_credential(&profiles, &credentials, revoke);
            });
            assert_eq!(decide(&credential_id(1)), Outcome::Unauthorized, "{case}");
            assert!(fired.get(), "{case}");
            assert!(still_pending(&fx, &nonce), "{case}");
            assert_eq!(rows_of_kind(&audit_path(&fx), row), 0, "{case}");

            let outcome = decide(&credential_id(2));
            assert_eq!(rows_of_kind(&audit_path(&fx), row), 1, "{case}");
            let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
            let entry = store.get(&nonce).unwrap();
            if approve {
                assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
                assert!(entry.attestation_blob_b64.is_some());
            } else {
                assert_eq!(outcome, Outcome::Rejected, "{case}");
                assert!(matches!(entry.kind, ApprovalKind::Rejected { .. }));
            }
        }
    }

    /// A remote requester the current files do not admit can neither approve
    /// nor reject, and a remote requester without a passkey identity is
    /// refused the same way; nothing is persisted and no row is written.
    #[test]
    #[serial]
    fn unauthorized_remote_requester_decides_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fx = fixture("remote-unauthorized");
        allow(&fx, &[credential_id(2)]);
        enroll(&fx, &credential_id(1));
        enroll(&fx, &credential_id(2));
        let nonce = insert(&fx.ctx, payment_entry(DEFAULT_TTL_MS));
        for decision in [
            approve_shown(&fx.ctx, nonce.clone()),
            Decision::Reject {
                nonce: nonce.clone(),
            },
        ] {
            assert_eq!(
                apply_decision(
                    &fx.ctx,
                    decision,
                    remote_requester(&fx, &credential_id(1), &nonce)
                ),
                Outcome::Unauthorized
            );
        }
        let RequestIdentity::Remote {
            authority,
            chain,
            rp_id,
            ..
        } = remote_requester(&fx, &credential_id(2), &nonce)
        else {
            unreachable!()
        };
        let os_identity = || RequestIdentity::Remote {
            identity: ApproverIdentity::OsUid(uid()),
            authority: authority.clone(),
            chain,
            rp_id: rp_id.clone(),
        };
        for decision in [
            approve_shown(&fx.ctx, nonce.clone()),
            Decision::Reject {
                nonce: nonce.clone(),
            },
        ] {
            assert_eq!(
                apply_decision(&fx.ctx, decision, os_identity()),
                Outcome::Unauthorized
            );
        }
        assert!(still_pending(&fx, &nonce));
        let log = std::fs::read_to_string(audit_path(&fx)).unwrap_or_default();
        assert!(!log.contains("approval_"), "{log}");
    }

    // ── What the page showed ───────────────────────────────────────────────

    /// One approvable entry of every kind an inbox approves, requested by
    /// this user on the fixture's network.
    fn every_inbox_kind() -> Vec<(&'static str, PendingApproval)> {
        let own = |mut entry: PendingApproval| {
            entry.process_uid = uid();
            entry
        };
        vec![
            ("PaymentSimulated", payment_entry(DEFAULT_TTL_MS)),
            (
                "TrustlineSimulated",
                fixtures::trustline_pending(
                    SOURCE_G,
                    "USDC",
                    "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                    None,
                    100,
                    42,
                    uid(),
                    DEFAULT_TTL_MS,
                ),
            ),
            (
                "ClaimSimulated",
                fixtures::claim_pending(
                    SOURCE_G,
                    [0x0a; 32],
                    Some(("XLM", 500)),
                    100,
                    1,
                    uid(),
                    DEFAULT_TTL_MS,
                ),
            ),
            (
                "RuleProposalSimulated",
                own(fixtures::rule_proposal_pending()),
            ),
            ("MppChargeSimulated", own(fixtures::mpp_pending())),
            (
                "ToolsetFirstInvokeGate",
                PendingApproval::new_toolset_first_invoke_gate_pending(
                    "my-toolset".to_owned(),
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                    "1.0.0".to_owned(),
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
                    "sign-payment".to_owned(),
                    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
                    "XLM".to_owned(),
                    0,
                    1_000_000,
                    uid(),
                    DEFAULT_TTL_MS,
                )
                .unwrap(),
            ),
            (
                "TrustlineClawbackOptIn",
                PendingApproval::new_trustline_clawback_opt_in_pending(
                    "stellar:testnet".to_owned(),
                    "USDC".to_owned(),
                    "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
                    uid(),
                    DEFAULT_TTL_MS,
                )
                .unwrap(),
            ),
        ]
    }

    /// Approves every inbox kind with `shown` as the page's digest and
    /// asserts the refusal: `approval.presence_changed`, the entry pending
    /// and unattested, no row and no grant.
    fn assert_every_kind_refuses_with(tag: &str, shown: Option<[u8; 32]>) {
        for (kind, entry) in every_inbox_kind() {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let fx = fixture(&format!("{tag}-{kind}"));
            let current = approval_view_digest(&entry, &fx.ctx.context.binding())
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_ne!(shown, Some(current), "{kind}");
            let nonce = insert(&fx.ctx, entry.clone());
            let outcome = apply_decision(
                &fx.ctx,
                Decision::Approve {
                    nonce: nonce.clone(),
                    shown_view_digest: shown,
                },
                RequestIdentity::Local,
            );
            assert_eq!(
                outcome,
                Outcome::PresenceRefused {
                    code: "approval.presence_changed",
                    message: "The consent details have changed; reload the approval page and \
                              review them again.",
                },
                "{kind}"
            );
            let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
            let stored = store.get(&nonce).expect("the entry stays");
            assert_eq!(stored.kind, entry.kind, "{kind}");
            assert!(stored.attestation_blob_b64.is_none(), "{kind}: unattested");
            drop(store);
            assert_eq!(
                rows_of_kind(&audit_path(&fx), "approval_attested"),
                0,
                "{kind}: no row"
            );
            assert!(
                !fx.ctx.grant_store_path_override.as_ref().unwrap().exists(),
                "{kind}: no grant"
            );
        }
    }

    /// An approve whose page rendered other terms than the entry holds now
    /// attests nothing, for every kind an inbox approves.
    #[test]
    #[serial]
    fn a_stale_view_digest_refuses_and_attests_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_every_kind_refuses_with("stale", Some([0x11; 32]));
    }

    /// An approve that names no view digest refuses as a stale one does.
    #[test]
    #[serial]
    fn an_approve_that_names_no_view_digest_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_every_kind_refuses_with("no-digest", None);
    }

    /// The entry is replaced while the approve waits for the attestation key,
    /// after the page's digest matched: the attest compares the replacement
    /// with the copy it compared, and attests nothing.
    #[test]
    #[serial]
    fn a_swap_during_the_key_wait_attests_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rule_d1 = {
            let (_, definition) = fixtures::rule_proposal_mutations()
                .into_iter()
                .find(|(label, _)| *label == "name")
                .unwrap();
            PendingApproval::new_rule_proposal_pending(
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
                "stellar:testnet".to_owned(),
                definition,
                "fixture summary".to_owned(),
                uid(),
                DEFAULT_TTL_MS,
            )
            .unwrap()
        };
        let mut rule_d2 = fixtures::rule_proposal_pending();
        rule_d2.process_uid = uid();
        let payment_d1 = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            90_000_000,
            None,
            100,
            1_234_567,
            uid(),
            DEFAULT_TTL_MS,
        );
        for (kind, shown_entry, swapped_in) in [
            (
                "PaymentSimulated",
                payment_entry(DEFAULT_TTL_MS),
                payment_d1,
            ),
            ("RuleProposalSimulated", rule_d2, rule_d1),
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let fx = fixture(&format!("key-wait-swap-{kind}"));
            let nonce = insert(&fx.ctx, shown_entry.clone());
            let mut swapped_in = swapped_in;
            swapped_in.approval_nonce.clone_from(&nonce);
            swapped_in.created_at_unix_ms = shown_entry.created_at_unix_ms;
            swapped_in.expires_at_unix_ms = shown_entry.expires_at_unix_ms;
            assert!(
                approval_view_digest(&swapped_in, &fx.ctx.context.binding()).is_ok(),
                "{kind}: the swapped-in entry holds a valid digest"
            );
            let store_path = fx.ctx.store_path.clone();
            let swap = swapped_in.clone();
            let fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired = std::rc::Rc::clone(&fired);
            let hook_nonce = nonce.clone();
            wait_hook::install(wait_hook::Wait::Key, move || {
                hook_fired.set(true);
                let mut store = PendingApprovalStore::open(store_path).unwrap();
                assert!(store.remove(&hook_nonce).unwrap());
                store.insert(swap, timefmt::now_unix_ms().unwrap()).unwrap();
            });
            let outcome = apply_decision(
                &fx.ctx,
                approve_shown(&fx.ctx, nonce.clone()),
                RequestIdentity::Local,
            );
            assert!(fired.get(), "{kind}: the swap ran after the comparison");
            assert_eq!(
                outcome,
                Outcome::PresenceRefused {
                    code: "approval.presence_changed",
                    message: "The consent details have changed; reload the approval page and review them again.",
                },
                "{kind}"
            );
            let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
            let stored = store.get(&nonce).unwrap();
            assert_eq!(stored.kind, swapped_in.kind, "{kind}");
            assert!(stored.attestation_blob_b64.is_none(), "{kind}: unattested");
            drop(store);
            assert_eq!(
                rows_of_kind(&audit_path(&fx), "approval_attested"),
                0,
                "{kind}"
            );
        }
    }

    #[test]
    #[serial]
    fn protecting_the_profile_during_the_key_wait_attests_nothing() {
        assert_profile_switch_refuses(|_, protect| {
            wait_hook::install(wait_hook::Wait::Key, protect)
        });
    }

    #[test]
    #[serial]
    fn protecting_the_profile_during_the_final_origin_read_attests_nothing() {
        assert_profile_switch_refuses(|fx, protect| {
            fx.ctx.consent = Some(Arc::new(crate::tests::RecordingConsent {
                on_origin_read: Some(Box::new(move |read| {
                    // Admission, after the key wait, then under the audit writer.
                    if read == 3 {
                        protect();
                    }
                })),
                ..Default::default()
            }));
        });
    }

    fn assert_profile_switch_refuses(
        install: impl FnOnce(&mut Fixture, Box<dyn Fn() + Send + Sync>),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fx = fixture("profile-switch");
        let standard = testnet_profile(ProtectionSetting::Standard);
        stellar_agent_core::profile::loader::save(&fx.ctx.context.profile_name, &standard).unwrap();
        let shown_entry = payment_entry(DEFAULT_TTL_MS);
        let nonce = insert(&fx.ctx, shown_entry.clone());
        let profile_name = fx.ctx.context.profile_name.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = Arc::clone(&fired);
        install(
            &mut fx,
            Box::new(move || {
                let protected = testnet_profile(ProtectionSetting::MainnetEquivalent);
                stellar_agent_core::profile::loader::save(&profile_name, &protected).unwrap();
                hook_fired.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        let outcome = apply_decision(
            &fx.ctx,
            approve_shown(&fx.ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert_eq!(
            outcome,
            presence_refusal(&WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceRequired,
            ))
            .unwrap()
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "the profile switch ran"
        );
        let store = PendingApprovalStore::open(fx.ctx.store_path.clone()).unwrap();
        let stored = store.get(&nonce).unwrap();
        assert_eq!(stored.kind, shown_entry.kind);
        assert!(stored.attestation_blob_b64.is_none());
        drop(store);
        assert_eq!(rows_of_kind(&audit_path(&fx), "approval_attested"), 0);
    }

    #[test]
    fn a_page_digest_is_read_only_from_its_exact_body() {
        let hex = "ab".repeat(32);
        let digest = decode_sha256_hex(&hex).unwrap();
        assert_eq!(
            shown_view_digest(format!(r#"{{"view_digest":"{hex}"}}"#).as_bytes()),
            Some(digest)
        );
        for body in [
            String::new(),
            "{}".to_owned(),
            r#"{"view_digest":null}"#.to_owned(),
            format!(r#"{{"view_digest":"{}"}}"#, "zz".repeat(32)),
            format!(r#"{{"view_digest":"{}"}}"#, &hex[..63]),
            format!(r#"{{"view_digest":"{hex}","nonce":"x"}}"#),
            format!(r#"["{hex}"]"#),
        ] {
            assert_eq!(shown_view_digest(body.as_bytes()), None, "{body}");
        }
    }

    use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;

    /// The decision context of a mainnet inbox over `fixture`, without a
    /// consent recording.
    fn mainnet_context(fixture: &ProtectedConsentFixture) -> DecisionContext {
        DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(
                fixture.name(),
                fixture.profile(),
            ),
            fixture.store_path(),
            fixture.profile().attestation_key_id.clone(),
            OwnerKeyContext::for_profile(fixture.name(), fixture.profile()),
            shared_writer(Arc::new(Mutex::new(fixture.audit_writer()))),
            None,
        )
        .with_presence_authority(fixture.authority())
    }

    fn presence_consumed() -> Outcome {
        presence_refusal(&WalletError::Approval(
            stellar_agent_core::ApprovalFailure::PresenceConsumed,
        ))
        .unwrap()
    }

    /// A mainnet context without a consent recording refuses a value approve
    /// before any row or attestation: the store and the audit log keep their
    /// bytes.
    #[test]
    #[serial]
    fn context_without_an_adapter_refuses_mainnet_value_consent() {
        let fixture = ProtectedConsentFixture::new("no-recording");
        let ctx = mainnet_context(&fixture);
        let entry = fixture.payment(600_000);
        insert(&ctx, entry.clone());
        let store = std::fs::read(&ctx.store_path).unwrap();
        let audit = std::fs::read(fixture.audit_path()).unwrap_or_default();
        assert_eq!(
            presence_approve(&ctx, &fixture, &entry),
            Outcome::Unavailable
        );
        assert_eq!(std::fs::read(&ctx.store_path).unwrap(), store);
        assert_eq!(
            std::fs::read(fixture.audit_path()).unwrap_or_default(),
            audit
        );
    }

    /// The log is free before a protected consent completes: the completion
    /// opens it.
    #[test]
    #[serial]
    fn a_protected_consent_completes_with_the_log_free() {
        let fixture = ProtectedConsentFixture::new("free-completion");
        let path = fixture.audit_path().with_file_name("free.log");
        let anchor = Arc::new(MemAnchor::default());
        let row_sink = anchored_sink(&path, &anchor);
        let recording = Arc::new(crate::tests::RecordingConsent {
            on_complete: Some(Box::new(move || {
                drop(open_anchored(&path, &anchor).expect("the approve released the log"));
            })),
            ..Default::default()
        });
        let mut ctx = mainnet_context(&fixture).with_consent_recording(recording.clone());
        ctx.row_sink = row_sink;
        let entry = fixture.payment(600_000);
        insert(&ctx, entry.clone());
        let outcome = presence_approve(&ctx, &fixture, &entry);
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        assert_eq!(
            recording.calls(),
            [(entry.approval_nonce, ConsentRowSource::Written)]
        );
    }

    /// A repeated mainnet approve of an attested value entry completes its
    /// consent as recovered, then keeps its `approval.presence_consumed`
    /// refusal. A refused completion answers unavailable.
    #[test]
    #[serial]
    fn inbox_repeated_approve_recovers_consent() {
        let fixture = ProtectedConsentFixture::new("repeated");
        let entry = fixture.payment(600_000);
        drop(fixture.consent(&entry));
        let recording = Arc::new(crate::tests::RecordingConsent::default());
        let ctx = mainnet_context(&fixture).with_consent_recording(recording.clone());
        assert_eq!(
            presence_approve(&ctx, &fixture, &entry),
            presence_consumed()
        );
        assert_eq!(
            recording.calls(),
            [(entry.approval_nonce.clone(), ConsentRowSource::Recovered)]
        );
        recording
            .refuse
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            presence_approve(&ctx, &fixture, &entry),
            Outcome::Unavailable
        );
    }

    /// Another handle attests the entry while the approve waits on the
    /// keyring. The approve then completes the durable consent as recovered
    /// before it answers: a refused completion answers unavailable, and a
    /// completed one answers as approved. Neither returns the attestation.
    #[test]
    #[serial]
    fn a_raced_approve_completes_consent_before_it_answers() {
        use stellar_agent_core::approval::{
            AttestationBinding, ConsentAuthorization, protected_fixtures::ATTESTATION_KEY,
        };
        for (refuse, publish) in [(true, false), (false, false), (true, true), (false, true)] {
            let fixture = ProtectedConsentFixture::new("raced");
            let entry = fixture.payment(600_000);
            let recording = Arc::new(crate::tests::RecordingConsent::default());
            recording
                .refuse
                .store(refuse, std::sync::atomic::Ordering::SeqCst);
            recording
                .publish
                .store(publish, std::sync::atomic::Ordering::SeqCst);
            let ctx = mainnet_context(&fixture).with_consent_recording(recording.clone());
            insert(&ctx, entry.clone());
            let policy = fixture.current_policy();
            let presence = fixture.presence(&entry, &policy);
            let (path, name, writer, raced) = (
                ctx.store_path.clone(),
                fixture.name().to_owned(),
                ctx.writer_for_test(),
                entry.clone(),
            );
            // A published competitor attests strictly and stores its handoff.
            wait_hook::install(wait_hook::Wait::Key, move || {
                let mut store = PendingApprovalStore::open(path).unwrap();
                let binding = AttestationBinding::new(
                    &name,
                    stellar_agent_core::approval::presence::MAINNET_CHAIN_ID,
                );
                let mut writer = writer.lock().unwrap();
                let audit = ConsentAudit::Writer(&mut writer);
                let authorization = ConsentAuthorization::Presence {
                    presence,
                    policy: &policy,
                };
                let grant = |_: &stellar_agent_core::approval::ToolsetGrantRequest<'_>,
                             _: &[u8; 32]| {
                    Err("no toolset grant in a mainnet consent".to_owned())
                };
                if publish {
                    attest_and_persist_with_row(
                        &mut store,
                        &raced,
                        &ATTESTATION_KEY,
                        &binding,
                        Surface::Serve,
                        audit,
                        authorization,
                        grant,
                    )
                    .unwrap();
                } else {
                    attest_and_persist(
                        &mut store,
                        &raced,
                        &ATTESTATION_KEY,
                        &binding,
                        Surface::Serve,
                        audit,
                        authorization,
                        grant,
                    )
                    .unwrap();
                }
            });
            let outcome = presence_approve(&ctx, &fixture, &entry);
            let stored = PendingApprovalStore::open(ctx.store_path.clone())
                .unwrap()
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .clone();
            assert!(stored.is_some(), "{refuse}");
            assert_eq!(
                outcome,
                if refuse {
                    Outcome::Unavailable
                } else {
                    Outcome::AlreadyResolved {
                        consent: ConsentState::Settled,
                    }
                },
                "{refuse}"
            );
            assert_eq!(
                recording.calls(),
                [(entry.approval_nonce.clone(), ConsentRowSource::Recovered)],
                "{refuse}"
            );
            assert_eq!(
                recording.published(),
                [publish],
                "a published race completes the winner's verified handoff"
            );
        }
    }

    #[test]
    #[serial]
    fn durable_revocation_after_keyring_wait_writes_no_attestation() {
        use std::sync::atomic::Ordering;
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let fixture = ProtectedConsentFixture::on_chain("revocation-wait", chain);
            let entry = fixture.payment(DEFAULT_TTL_MS);
            let recording = Arc::new(crate::tests::RecordingConsent::default());
            let ctx = mainnet_context(&fixture).with_consent_recording(recording.clone());
            insert(&ctx, entry.clone());
            let before = std::fs::read(fixture.store_path()).unwrap();
            let changed = recording.clone();
            wait_hook::install(wait_hook::Wait::Key, move || {
                assert_eq!(changed.revocation_calls.load(Ordering::SeqCst), 0);
                changed.revoked.store(true, Ordering::SeqCst);
            });
            assert_eq!(
                presence_approve(&ctx, &fixture, &entry),
                Outcome::Unavailable
            );
            assert_eq!(recording.revocation_calls.load(Ordering::SeqCst), 1);
            assert!(recording.calls().is_empty());
            assert_eq!(rows_of_kind(&fixture.audit_path(), "approval_attested"), 0);
            assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
        }
    }

    /// On standard testnet, an approve and its repeat never call the consent
    /// recording and keep their outcomes.
    #[test]
    #[serial]
    fn testnet_consent_calls_no_facade() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let Fixture { _dir, ctx, .. } = fixture("testnet-recording");
        let recording = Arc::new(crate::tests::RecordingConsent::default());
        let ctx = ctx.with_consent_recording(recording.clone());
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            10,
            None,
            100,
            7,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = insert(&ctx, entry);
        let outcome = apply_decision(
            &ctx,
            approve_shown(&ctx, nonce.clone()),
            RequestIdentity::Local,
        );
        assert!(
            matches!(outcome, Outcome::Attested { .. }),
            "a testnet payment attests: {outcome:?}"
        );
        assert_eq!(
            apply_decision(&ctx, approve_shown(&ctx, nonce), RequestIdentity::Local),
            Outcome::AlreadyResolved {
                consent: ConsentState::Settled
            }
        );
        assert!(recording.calls().is_empty());
        assert_eq!(
            recording
                .revocation_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// A mainnet trustline clawback opt-in keeps its consent path with and
    /// without a recording: it attests without a blob, a repeat refuses as
    /// consumed, and the recording is never called.
    #[test]
    #[serial]
    fn excluded_entries_keep_their_consent_path() {
        for recorded in [false, true] {
            let fixture = ProtectedConsentFixture::new("excluded");
            let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                "stellar:mainnet".to_owned(),
                "USDC".to_owned(),
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
                uid(),
                600_000,
            )
            .unwrap();
            let recording = Arc::new(crate::tests::RecordingConsent::default());
            let mut ctx = mainnet_context(&fixture);
            if recorded {
                ctx = ctx.with_consent_recording(recording.clone());
            }
            insert(&ctx, entry.clone());
            let outcome = presence_approve(&ctx, &fixture, &entry);
            assert!(
                matches!(
                    outcome,
                    Outcome::Attested {
                        attestation: None,
                        ..
                    }
                ),
                "{recorded}: {outcome:?}"
            );
            assert_eq!(
                presence_approve(&ctx, &fixture, &entry),
                presence_consumed()
            );
            assert!(recording.calls().is_empty(), "{recorded}");
        }
    }
}
