//! `approve --id`: lets the operator decide one pending approval.
//!
//! # What the operator consents to
//!
//! This command builds the summary; it never shows a text that the agent wrote as a summary. A
//! payment, claim or trustline is decoded from the envelope of the entry. An entry whose digest and
//! envelope disagree is refused before the question. On a protected profile, an entry that binds an
//! intent shows that stored intent instead, because the attestation then binds the digest of the
//! intent. Stdout carries only the final JSON envelope.
//!
//! # Who may approve
//!
//! The entry records the user that created it. Another local user is refused, and the attestation
//! binds the same identity, so that user cannot reuse it.
//!
//! On standard testnet the answer is `y` or `yes` at the prompt, or `--yes`. For a tool grant the
//! command stores the grant and tries to remove its entry. The other kinds that can be approved
//! here get an attestation; passkey registration and signing requests are refused.
//!
//! On a protected profile terminal input is never consent, and `--yes` is refused.
//! [`approve_with_presence`] waits for a verified assertion of a passkey in the owner-signed
//! policy.
//!
//! # Errors to the operator and to the agent
//!
//! This command names the exact cause, because the operator owns the wallet. The MCP commit gives
//! one common code for an absent, an expired and a forged approval, so an agent cannot tell them
//! apart.

use std::io::Write;
use std::path::Path;

use clap::Args;
use serde::Serialize;

use stellar_agent_approval_ui::decision::{check_consent_origin, check_consent_revocation};
use stellar_agent_core::amount::StellarAmount;
use stellar_agent_core::approval::view::{PACKAGE_SHASUM_DISPLAY_LEN, format_trustline_limit};
use stellar_agent_core::approval::{
    APPROVED_MESSAGE, ApprovalContext, ApprovalKind, ApproverIdentity, AttestedApprover,
    ConsentAudit, ConsentAuthorization, ContextRuleProposalSnapshot, DEFAULT_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF, OperatorRowSink, PendingApproval, PendingApprovalStore,
    PresenceApprovalAuthority, RuleProposalContextType, RuleProposalSignerKind, Surface,
    ToolsetGrantRequest,
    attest::{attest_and_persist_with_row, consumed_error},
    classic_entry_summary, load_and_validate_entry, load_attestation_key, open_with_retry,
    presence_consent_subject, process_uid_for_attestation, try_decode_spending_limit_params,
};
use stellar_agent_core::audit_log::audit_writer_refusal;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::envelope_decode::ClassicOperation;
use stellar_agent_core::error::{ApprovalFailure, InternalError, ValidationError, WalletError};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::timefmt::{self, unix_ms_to_rfc3339};
use stellar_agent_network::keyring::init_platform_keyring_store;
use stellar_agent_network::operation_entry::{
    commit_consent, consent_completion, operation_refusal,
};
use stellar_agent_network::policy_state::{
    ApprovalState, ApprovalStatus, ApprovalView, ConsentRow, PersistedWindowStore,
};

use super::common::{ExecutionExpiry, approval_store_path};
use crate::common::consent::{OperatorRowOutcome, WriterHold, acquire_operator_row_sink};
use crate::common::help;
use crate::common::intent_summary::stroop_amount;
use crate::common::presence::{OpenMode, acquire_presence_with_mode};
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::protected_confirm::{CONSENT_LINE, SIGNED_CONSENT_LINE, show_summary};
use crate::common::{render, resolve_profile_name};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct RunArgs {
    /// Print the address of the approval page instead of opening it; protected profiles only.
    #[arg(long, conflicts_with = "yes")]
    pub(crate) open_by_operator: bool,
    #[arg(long = "id", value_name = "APPROVAL_ID", allow_hyphen_values = true, help = help::APPROVE_ID)]
    pub(crate) id: Option<String>,

    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(crate) profile: Option<String>,

    /// Approve without asking; standard testnet only. For tests and scripts.
    #[arg(long = "yes")]
    pub(crate) yes: bool,
}

#[derive(Debug, Serialize)]
struct ApproveRunData {
    approval_nonce: String,
    attested: bool,
    /// The local user that the attestation binds; see [`process_uid_for_attestation`].
    process_uid: String,
    expires_at_unix_ms: u64,
    expires_at_utc: String,
    #[serde(flatten)]
    execution: Option<ExecutionExpiry>,
    /// Present only for a rule proposal. The owner hands it to the agent for
    /// `stellar_rule_create_commit`. Every other commit reads the approval from the store.
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_attestation: Option<String>,
    audit: OperatorRowOutcome,
    /// Absent for a row that is already in the log.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_code: Option<&'static str>,
    /// Present only for protected consent.
    #[serde(skip_serializing_if = "Option::is_none")]
    presence: Option<PresenceData>,
}

impl ApproveRunData {
    fn attested(
        approval_nonce: String,
        process_uid: String,
        expires_at_unix_ms: u64,
        execution: Option<ExecutionExpiry>,
        approval_attestation: Option<String>,
        audit: OperatorRowOutcome,
        presence: Option<PresenceData>,
    ) -> Self {
        Self {
            approval_nonce,
            attested: true,
            process_uid,
            expires_at_unix_ms,
            expires_at_utc: unix_ms_to_rfc3339(expires_at_unix_ms),
            execution,
            approval_attestation,
            audit,
            audit_code: audit.code(),
            presence,
        }
    }
}

/// Tells the owner how to go on. A rule proposal gets no notice, because the owner has to
/// hand over the attestation from the JSON. A failed write is ignored: the approval is already
/// stored.
fn print_approved_notice(attestation: Option<&str>) {
    if attestation.is_none() {
        let _ = writeln!(std::io::stderr(), "{APPROVED_MESSAGE}");
    }
}

#[derive(Debug, Serialize)]
struct PresenceData {
    /// Always `"webauthn_uv"`: user presence and user verification.
    method: &'static str,
    credential_fingerprint: String,
    /// The consent request id. The envelope and the consent row carry the same one.
    request_id: String,
}

fn missing_id_refusal() -> WalletError {
    WalletError::Validation(ValidationError::ConfigInvalid {
        component: "approve",
        reason: "--id <APPROVAL_ID> is required for `stellar-agent approve`".to_owned(),
    })
}

fn consent_error_envelope(error: &WalletError) -> Envelope<()> {
    use stellar_agent_core::error::{
        AuthError, ENROLLED_SIGNER_MISMATCH_CODE, ENROLLED_SIGNER_MISMATCH_MESSAGE,
    };

    if matches!(
        error,
        WalletError::Auth(AuthError::EnrolledSignerMismatch { .. })
    ) {
        Envelope::err_raw(
            ENROLLED_SIGNER_MISMATCH_CODE,
            ENROLLED_SIGNER_MISMATCH_MESSAGE,
        )
    } else {
        Envelope::err(error)
    }
}

pub(crate) async fn run(args: RunArgs) -> i32 {
    let nonce = match &args.id {
        Some(n) if !n.is_empty() => n.clone(),
        _ => {
            render::render_json(&Envelope::<()>::err(&missing_id_refusal()));
            return 1;
        }
    };

    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    // Reconciled, because the attestation key and the approval store come from this file. A file
    // that names another profile must not attest under this name.
    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    // Before the store opens, so a refused option changes nothing.
    if let Err(envelope) = protected_approve_rule(&profile, args.yes) {
        render::render_json(&envelope);
        return 1;
    }
    if args.open_by_operator
        && let Err(envelope) = crate::commands::profile::policy_check::guard_consent_operator_open(
            &profile_name,
            &profile,
        )
    {
        render::render_json(&envelope);
        return 1;
    }

    let context =
        stellar_agent_core::approval::ApprovalContext::from_profile(&profile_name, &profile);

    let store_path = match approval_store_path(&profile_name) {
        Ok(p) => p,
        Err(e) => {
            render::render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };

    let mut store =
        match open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF) {
            Ok(s) => s,
            Err(e) => {
                let err = super::common::approval_store_open_error(&e);
                render::render_json(&Envelope::<()>::err(&err));
                return 1;
            }
        };

    let our_uid = match process_uid_for_attestation() {
        Ok(uid) => uid,
        Err(e) => {
            let err = WalletError::Approval(ApprovalFailure::UidUnavailable {
                detail: format!("process UID derivation failed: {e}"),
            });
            render::render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    let identity = ApproverIdentity::OsUid(our_uid.clone());
    store = match recover_durable_consent(store, &store_path, &context, &profile, &nonce) {
        Ok(store) => store,
        Err(error) => {
            render::render_json(&consent_error_envelope(&error));
            return 1;
        }
    };
    // The empty allowlist is never read: it applies to a remote identity only.
    let entry = match load_and_validate_entry(&store, &nonce, &identity, &[]) {
        Ok(entry) => entry,
        Err(e) => {
            // A spent entry keeps its attestation, but nothing is left of the approval.
            let spent = matches!(
                e,
                WalletError::Approval(ApprovalFailure::AlreadyAttested { .. })
            ) && matches!(
                store.get(&nonce).map(|entry| &entry.kind),
                Some(ApprovalKind::Consumed { .. })
            );
            let e = if spent { consumed_error() } else { e };
            render::render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };

    if profile.protection_requirements().is_protected() {
        return match approve_with_presence(
            store,
            &store_path,
            &entry,
            &context,
            &profile,
            args.open_by_operator.into(),
        )
        .await
        {
            Ok(approved) => {
                let request_id = approved.presence.request_id.clone();
                print_approved_notice(approved.attestation.as_deref());
                render::render_json(&Envelope::ok_with_request_id(
                    ApproveRunData::attested(
                        nonce,
                        our_uid,
                        entry.expires_at_unix_ms,
                        approved.execution,
                        approved.attestation,
                        approved.audit,
                        Some(approved.presence),
                    ),
                    request_id,
                ));
                0
            }
            Err(e) => {
                render::render_json(&consent_error_envelope(&e));
                1
            }
        };
    }

    // The owner can take any time to answer, and the keyring can ask for a password. The agent's
    // calls need the store meanwhile, so it stays closed until the key is loaded.
    drop(store);
    match prompt_approval(&entry, &context, args.yes) {
        Ok(true) => {}
        Ok(false) => {
            let err = WalletError::Approval(ApprovalFailure::Denied {
                detail: "user declined the pending approval".to_owned(),
            });
            render::render_json(&Envelope::<()>::err(&err));
            return 1;
        }
        Err(e) => {
            render::render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    }

    if let Err(e) = init_platform_keyring_store() {
        render::render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    let entry_ref = &profile.attestation_key_id;
    let owner = stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
        &profile_name,
        &profile,
    );
    let key_bytes = match load_attestation_key(entry_ref, &owner) {
        Ok(k) => k,
        Err(e) => {
            render::render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };

    let (mut store, entry) =
        match super::common::reopen_shown_entry(&store_path, &context.binding(), &entry) {
            Ok(reopened) => reopened,
            Err(e) => {
                render::render_json(&Envelope::<()>::err(&e));
                return 1;
            }
        };

    // The row comes first. When the audit log refuses it, nothing is persisted.
    let (approval_attestation, audit) =
        match approve_with_consent_row(&mut store, &entry, &key_bytes, &context, &profile) {
            Ok(approved) => approved,
            Err(e) => {
                render::render_json(&Envelope::<()>::err(&e));
                return 1;
            }
        };

    print_approved_notice(approval_attestation.as_deref());
    render::render_json(&Envelope::ok(ApproveRunData::attested(
        nonce,
        our_uid,
        entry.expires_at_unix_ms,
        None,
        approval_attestation,
        audit,
        None,
    )));
    0
}

struct PresenceApproved {
    execution: Option<ExecutionExpiry>,
    attestation: Option<String>,
    audit: OperatorRowOutcome,
    presence: PresenceData,
}

/// Obtains and records the protected consent of `entry`.
///
/// The order matters:
///
/// 1. Check the entry, show the summary and check the durable record.
/// 2. For a published kind, reacquire the evidence slot. No audit writer is held for it.
/// 3. Wait for the passkey with the pending store released, so other processes can use it.
/// 4. Load the attestation key while no lock is held.
/// 5. Reopen the store and check the entry, the durable record and the current policy again,
///    because each can change during the wait. The attester repeats the checks of the entry, the
///    policy and the deadlines of the ceremony under the store lock.
/// 6. Write the row and the attestation, release the store and the admission, and commit the
///    durable consent. An entry with a durable record succeeds only after that commit.
///
/// # Errors
///
/// - `approval.wrong_kind` for a kind without a protected consent path.
/// - `approval.presence_unavailable` when the summary or the consent line cannot be shown.
/// - `approval.not_found` for a value entry without a durable record, and the refusals of
///   [`validate_durable_approval`].
/// - `approval.presence_changed` for an entry that changed since it was shown.
/// - `audit.outbox_evidence_unusable` or `approval.evidence_capacity` when a published kind gets no
///   evidence slot.
/// - The refusals of [`acquire_presence_with_mode`], the policy, the key, the audit log and the
///   stores. After the attestation is stored, a failed commit leaves it in place, and the next run
///   tries to complete it through [`recover_durable_consent`].
async fn approve_with_presence(
    store: PendingApprovalStore,
    store_path: &Path,
    entry: &PendingApproval,
    context: &ApprovalContext,
    profile: &Profile,
    mode: OpenMode,
) -> Result<PresenceApproved, WalletError> {
    check_entry_terms(entry)?;
    presence_consent_subject(entry, &context.binding())?;
    drop(store);
    init_platform_keyring_store()?;
    let authority = PresenceApprovalAuthority::for_profile(&context.profile_name)?;
    let current = authority.load_current()?;
    context.check_policy(&current)?;
    let intent = crate::common::presence::stored_intent(entry, &context.profile_name, &current)?;
    let shown = if let Some(intent) = intent.as_ref() {
        let mut rendered = Vec::new();
        let envelope = classic_entry_summary(&entry.kind).and_then(Result::ok);
        crate::common::intent_summary::write(intent, envelope.as_ref(), &mut rendered)
            .and_then(|()| show_summary(&rendered))
    } else {
        render_summary(entry, context)
    };
    shown.map_err(|_| WalletError::Approval(ApprovalFailure::PresenceUnavailable))?;
    let window = PersistedWindowStore::for_profile(&context.profile_name);
    let durable = durable_approval(&window, profile, context, entry, intent.as_ref())?;
    let integrated = durable.as_ref().is_some_and(|view| {
        stellar_agent_network::policy_state::approvals::delivery_enforced(
            &context.profile_name,
            view.record.kind,
        )
    });
    let reservation = durable
        .as_ref()
        .filter(|_| integrated)
        .map(|view| {
            let outbox = crate::common::consent::consent_outbox(profile, &context.profile_name)?;
            stellar_agent_network::operation_entry::ConsentAdmission::reacquire(
                &window,
                profile,
                view.record.operation_id,
                &view.record.facts(),
                &outbox,
            )
        })
        .transpose()?;
    let signed =
        crate::commands::profile::policy_check::has_signed_origin(&context.profile_name, profile);
    let consent_line = if signed {
        SIGNED_CONSENT_LINE
    } else {
        CONSENT_LINE
    };
    show_summary(format!("{consent_line}\n").as_bytes())
        .map_err(|_| WalletError::Approval(ApprovalFailure::PresenceUnavailable))?;
    let business_id = durable.as_ref().and_then(|view| view.business_id.as_ref());
    let presence =
        acquire_presence_with_mode(entry, context, &authority, store_path, business_id, mode)
            .await?;
    let data = PresenceData {
        method: "webauthn_uv",
        credential_fingerprint: presence.credential_fingerprint().to_owned(),
        request_id: presence.request_id().to_owned(),
    };
    // The keyring can ask for a password, so the key loads before the policy guard and the store
    // lock are taken.
    let key = load_attestation_key(
        &profile.attestation_key_id,
        &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
            &context.profile_name,
            profile,
        ),
    )?;
    let admission = authority.admit()?;
    let (mut store, entry) =
        super::common::reopen_shown_entry(store_path, &context.binding(), entry)?;
    let entry = &entry;
    // A revocation can commit while the ceremony and the key load hold no store lock.
    durable_approval(&window, profile, context, entry, intent.as_ref())?;
    let current = authority.load_admitted(&admission)?;
    context.check_policy(&current)?;
    let policy = current.into_policy();
    let (attestation, audit, outbox_row) = record_consent(
        &mut store,
        entry,
        &key,
        context,
        profile,
        ConsentAuthorization::PresenceAdmitted {
            presence,
            policy: &policy,
            admission: &admission,
        },
        reservation,
    )?;
    let completion = if integrated {
        Some(crate::common::consent::publication_completion(
            store,
            profile,
            &context.profile_name,
            &entry.approval_nonce,
            &policy,
            admission,
        )?)
    } else {
        let completion = durable
            .map(|_| {
                consent_completion(
                    &store,
                    &window,
                    profile,
                    &context.profile_name,
                    &entry.approval_nonce,
                    &policy,
                    outbox_row.map_or(ConsentRow::Written, ConsentRow::Queued),
                    &admission,
                )
            })
            .transpose()?;
        drop(store);
        drop(admission);
        completion
    };
    let execution = if let Some(completion) = completion {
        let committed = commit_consent(&window, profile, &completion)?;
        committed.record.execution_end().map(ExecutionExpiry::new)
    } else {
        None
    };
    Ok(PresenceApproved {
        execution,
        attestation,
        audit,
        presence: data,
    })
}

/// The durable record of `entry`, checked by [`validate_durable_approval`].
///
/// Returns `None` for a profile that is not protected and for a kind that has no record.
///
/// # Errors
///
/// `approval.not_found` when a value entry has no record, the store's read refusals, and the
/// refusals of [`validate_durable_approval`].
pub(crate) fn durable_approval(
    window: &PersistedWindowStore,
    profile: &Profile,
    context: &ApprovalContext,
    entry: &PendingApproval,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
) -> Result<Option<ApprovalView>, WalletError> {
    if !profile.protection_requirements().is_protected()
        || !matches!(
            entry.kind,
            ApprovalKind::PaymentSimulated { .. }
                | ApprovalKind::ClaimSimulated { .. }
                | ApprovalKind::TrustlineSimulated { .. }
                | ApprovalKind::X402Payment { .. }
        )
    {
        return Ok(None);
    }
    init_platform_keyring_store()?;
    let view = ApprovalStatus::new(window, profile)
        .find_by_nonce(&entry.approval_nonce)
        .map_err(operation_refusal)?
        .ok_or_else(|| {
            WalletError::Approval(ApprovalFailure::NotFound {
                detail: "no durable approval record for that approval ID".to_owned(),
            })
        })?;
    validate_durable_approval(&view, entry, context, intent)?;
    Ok(Some(view))
}

/// Checks that the durable record is still open and that `entry` states the same facts.
///
/// The pending file is not authenticated, so its kind, subject and times must equal those of the
/// record. An entry that is already attested under an intent may be past its waiting time, because
/// its consent only has to be completed.
///
/// # Errors
///
/// `approval.revoked`, `approval.consumed`, `approval.expired`, `approval.clock_error`,
/// `approval.wrong_kind` for another kind or subject, and `approval.attestation_invalid` when the
/// subject or the times differ.
fn validate_durable_approval(
    view: &ApprovalView,
    entry: &PendingApproval,
    context: &ApprovalContext,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
) -> Result<(), WalletError> {
    use stellar_agent_core::approval::witness::ApprovedKind;

    let record = &view.record;
    match record.state {
        ApprovalState::Revoked => {
            return Err(WalletError::Approval(ApprovalFailure::revoked()));
        }
        ApprovalState::Consumed => {
            return Err(WalletError::Approval(ApprovalFailure::Consumed {
                detail: "this approval was already spent on a submission".to_owned(),
            }));
        }
        ApprovalState::Pending => {}
    }
    let now = timefmt::now_unix_ms().map_err(|error| {
        WalletError::Approval(ApprovalFailure::ClockError {
            detail: error.to_string(),
        })
    })?;
    let recovering_intent = intent.is_some() && entry.attestation_blob_b64.is_some();
    if !recovering_intent && (now < record.created_at_ms || now >= record.waiting_expires_at_ms) {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "the consent is outside the waiting window".to_owned(),
        }));
    }
    let kind_matches = matches!(
        (&entry.kind, record.kind),
        (ApprovalKind::PaymentSimulated { .. }, ApprovedKind::Payment)
            | (ApprovalKind::ClaimSimulated { .. }, ApprovedKind::Claim)
            | (
                ApprovalKind::TrustlineSimulated { .. },
                ApprovedKind::Trustline
            )
            | (ApprovalKind::X402Payment { .. }, ApprovedKind::X402Payment)
    );
    if !kind_matches || entry.subject_kind != record.subject_kind {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "the approval does not bind this kind of subject".to_owned(),
        }));
    }
    let subject = match intent {
        Some(intent) => *intent.digest().as_bytes(),
        None => presence_consent_subject(entry, &context.binding())?,
    };
    if subject != record.subject
        || entry.created_at_unix_ms != record.created_at_ms
        || entry.expires_at_unix_ms != record.waiting_expires_at_ms
    {
        return Err(WalletError::Approval(ApprovalFailure::AttestationInvalid {
            detail: "the approval does not match the signed inbox facts".to_owned(),
        }));
    }
    Ok(())
}

/// Completes a consent that was attested but not committed to the window.
///
/// Returns the reopened store. It runs before the entry is validated, which would refuse an entry
/// that is already attested. Without anything to complete, the store comes back unchanged.
fn recover_durable_consent(
    store: PendingApprovalStore,
    store_path: &Path,
    context: &ApprovalContext,
    profile: &Profile,
    nonce: &str,
) -> Result<PendingApprovalStore, WalletError> {
    let Some(entry) = store.get(nonce).cloned() else {
        return Ok(store);
    };
    init_platform_keyring_store()?;
    check_consent_origin(
        context,
        &store,
        &entry,
        Some(&super::consent_record::DurableConsents::new(
            &context.profile_name,
            profile,
        )),
    )?;
    let window = PersistedWindowStore::for_profile(&context.profile_name);
    // Without a record nothing needs completion. An envelope entry of a value kind must have its
    // record even before it is attested. For a standard entry, `check_consent_origin` above already
    // proved that no protected record exists.
    if entry.subject_kind == stellar_agent_core::approval::subject::SubjectKind::EnvelopeText {
        let durable = durable_approval(&window, profile, context, &entry, None)?;
        if entry.attestation_blob_b64.is_none()
            || durable.is_none_or(|view| view.record.consent.is_some())
        {
            return Ok(store);
        }
    } else if entry.attestation_blob_b64.is_none() {
        return Ok(store);
    }
    drop(store);
    init_platform_keyring_store()?;
    let authority = PresenceApprovalAuthority::for_profile(&context.profile_name)?;
    let admission = authority.admit()?;
    let current = authority.load_admitted(&admission)?;
    context.check_policy(&current)?;
    let intent = crate::common::presence::stored_intent(&entry, &context.profile_name, &current)?;
    let store = open_with_retry(store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|error| super::common::approval_store_open_error(&error))?;
    let durable = durable_approval(&window, profile, context, &entry, intent.as_ref())?;
    if durable
        .as_ref()
        .is_none_or(|view| view.record.consent.is_some())
    {
        return Ok(store);
    }
    if let Some(view) = durable.filter(|view| {
        stellar_agent_network::policy_state::approvals::delivery_enforced(
            &context.profile_name,
            view.record.kind,
        )
    }) {
        // Both guards go before the outbox is used, as on the ceremony path, and are taken again.
        drop(store);
        drop(current);
        drop(admission);
        let outbox = crate::common::consent::consent_outbox(profile, &context.profile_name)?;
        stellar_agent_network::operation_entry::ConsentAdmission::reacquire(
            &window,
            profile,
            view.record.operation_id,
            &view.record.facts(),
            &outbox,
        )?;
        let authority = PresenceApprovalAuthority::for_profile(&context.profile_name)?;
        let admission = authority.admit()?;
        let current = authority.load_admitted(&admission)?;
        context.check_policy(&current)?;
        let policy = current.into_policy();
        let store = open_with_retry(store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|error| super::common::approval_store_open_error(&error))?;
        let completion = crate::common::consent::publication_completion(
            store,
            profile,
            &context.profile_name,
            nonce,
            &policy,
            admission,
        )?;
        commit_consent(&window, profile, &completion)?;
        return open_with_retry(store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|error| super::common::approval_store_open_error(&error));
    }
    let policy = current.into_policy();
    let completion = consent_completion(
        &store,
        &window,
        profile,
        &context.profile_name,
        nonce,
        &policy,
        ConsentRow::Recovered,
        &admission,
    )?;
    drop(store);
    drop(admission);
    commit_consent(&window, profile, &completion)?;
    open_with_retry(store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|error| super::common::approval_store_open_error(&error))
}

fn approve_with_consent_row(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    context: &ApprovalContext,
    profile: &Profile,
) -> Result<(Option<String>, OperatorRowOutcome), WalletError> {
    record_consent(
        store,
        entry,
        key_bytes,
        context,
        profile,
        ConsentAuthorization::Standard(&AttestedApprover::Local),
        None,
    )
    .map(|(attestation, outcome, _row)| (attestation, outcome))
}

/// Writes the consent row, then persists the approval.
///
/// # Errors
///
/// The refusals of [`acquire_operator_row_sink`], [`check_consent_origin`],
/// [`check_consent_revocation`] and [`attest_and_persist_with_row`], the [`audit_writer_refusal`]
/// of a row that cannot be prepared, and `audit.chain_key_unavailable` for a poisoned writer. A
/// refused row leaves the store unchanged; after a failure of the anchor alone, the log can hold it.
/// A store failure leaves the row, and after an unconfirmed write the approval can be in force.
///
/// A tool grant is stored before its pending entry is removed, and a failed removal is only logged.
/// So a success can leave the entry, which can then be approved again until it expires.
fn record_consent(
    store: &mut PendingApprovalStore,
    entry: &PendingApproval,
    key_bytes: &[u8],
    context: &ApprovalContext,
    profile: &Profile,
    authorization: ConsentAuthorization<'_>,
    reservation: Option<stellar_agent_core::audit_log::EvidenceReservation>,
) -> Result<
    (
        Option<String>,
        OperatorRowOutcome,
        Option<stellar_agent_core::audit_log::OutboxRowRef>,
    ),
    WalletError,
> {
    let profile_name = context.profile_name.as_str();
    let persist_grant = |req: &ToolsetGrantRequest<'_>, key: &[u8; 32]| {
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
            key,
            req.binding,
            None, // No grant-store-path override in the production CLI approve path.
        )
        .map(|_grant| ())
        .map_err(|e| e.to_string())
    };
    let sink = acquire_operator_row_sink(profile, profile_name, WriterHold::Process)?
        .with_evidence_reservation(reservation);
    let outcome = match &sink {
        OperatorRowSink::Writer(_) => OperatorRowOutcome::Written,
        OperatorRowSink::Outbox(_) => OperatorRowOutcome::Queued,
    };
    let mut guard = None;
    let audit = sink
        .audit(&mut guard)
        .ok_or_else(|| {
            tracing::error!(
                event_kind = "approval_attested",
                "approve: audit writer mutex poisoned; refusing the approval"
            );
            WalletError::Validation(ValidationError::AuditWriterOpenFailed {
                profile: profile_name.to_owned(),
            })
        })?
        .prepare()
        .map_err(|error| audit_writer_refusal(profile_name, &error))?;
    // While this waits for the audit log, another process can change the profile and, when the
    // caller holds no policy guard, revoke the approval. The row is prepared, so no wait for the
    // log follows these two checks.
    let consents = super::consent_record::DurableConsents::new(profile_name, profile);
    check_consent_origin(context, store, entry, Some(&consents))?;
    check_consent_revocation(context, entry, Some(&consents))?;
    let (attestation, outbox_row) = attest_and_persist_with_row(
        store,
        entry,
        key_bytes,
        &context.binding(),
        Surface::Cli,
        ConsentAudit::Prepared(audit),
        authorization,
        persist_grant,
    )?;
    Ok((attestation, outcome, outbox_row))
}

/// Refuses `--yes` on a protected profile, where only a passkey gives consent.
///
/// # Errors
///
/// `approve.yes_refused_on_mainnet` on mainnet and `approval.presence_required` on protected
/// testnet.
fn protected_approve_rule(profile: &Profile, yes: bool) -> Result<(), Envelope<()>> {
    if profile.chain_id.is_mainnet() && yes {
        return Err(Envelope::<()>::err_raw(
            "approve.yes_refused_on_mainnet",
            YES_REFUSED_ON_MAINNET,
        ));
    }
    if profile.protection_requirements().is_protected() && yes {
        return Err(Envelope::<()>::err_raw(
            "approval.presence_required",
            "approve --yes is refused on a protected testnet profile; approval requires a verified assertion from a passkey in the owner-signed policy.",
        ));
    }
    Ok(())
}

const YES_REFUSED_ON_MAINNET: &str = "approve --yes is refused on a mainnet profile; approve with a pinned passkey in the local browser.";

/// Refuses an entry whose stored terms, destination or envelope contradict each other.
///
/// Both approval paths call it before the question or the ceremony, and before the audit sink.
fn check_entry_terms(entry: &PendingApproval) -> Result<(), WalletError> {
    stellar_agent_core::approval::verify_entry_terms(&entry.kind)?;
    stellar_agent_core::approval::verify_stored_destination(&entry.kind)?;
    match classic_entry_summary(&entry.kind) {
        Some(Err(error)) => Err(error),
        _ => Ok(()),
    }
}

/// Shows the summary, checks the entry, and asks. `--yes` skips the question, never the check.
///
/// # Errors
///
/// The refusal of [`check_entry_terms`]. Without `--yes` also `internal.unexpected_state` when the
/// summary cannot be written, because the owner would answer without having seen it.
fn prompt_approval(
    entry: &PendingApproval,
    context: &stellar_agent_core::approval::ApprovalContext,
    auto_approve: bool,
) -> Result<bool, WalletError> {
    let shown = render_summary(entry, context);
    // With `--yes` the caller has decided already, so a failed write does not stop the approval.
    if !auto_approve {
        shown.map_err(|error| {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: format!(
                    "approve.summary_unwritable: the approval summary could not be written to \
                     stderr: {}; nothing was approved. Run the command again with stderr on a \
                     terminal",
                    error.kind()
                ),
            })
        })?;
    }
    check_entry_terms(entry)?;
    if auto_approve {
        return Ok(true);
    }
    Ok(prompt_yn())
}

/// Formats the full rule that a rule proposal would install.
///
/// The digest binds these fields, so none is shortened: every signer appears with its full
/// delegated address or available external public key, and every policy with its decoded limit or
/// its raw parameters. The digest also binds the account, the summary line and the snapshot
/// version, which are not part of this text.
fn render_rule_proposal_definition(definition: &ContextRuleProposalSnapshot) -> String {
    use render::escape_for_terminal as esc;
    let mut lines = Vec::new();

    match &definition.context_type {
        RuleProposalContextType::Default => {
            lines.push(
                "  Context:           Default\n  \
                 WARNING: Default context grants ACCOUNT-WIDE AUTHORITY — \
                 this rule authorizes ANY contract invocation, not a scoped \
                 subset."
                    .to_owned(),
            );
        }
        RuleProposalContextType::CallContract { contract } => {
            lines.push(format!(
                "  Context:           CallContract {}",
                esc(contract)
            ));
        }
        RuleProposalContextType::CreateContract { wasm_hash_hex } => {
            lines.push(format!(
                "  Context:           CreateContract (wasm hash) {}",
                esc(wasm_hash_hex)
            ));
        }
        // A new context type must not hide the other fields.
        other => {
            lines.push(format!(
                "  Context:           (unrecognized: {})",
                esc(&format!("{other:?}"))
            ));
        }
    }

    lines.push(format!("  Rule name:         {}", esc(&definition.name)));
    let expiry = match definition.valid_until {
        Some(ledger) => format!("expires at ledger {ledger}"),
        None => "permanent (no expiry)".to_owned(),
    };
    lines.push(format!("  Expiry:            {expiry}"));

    lines.push(format!("  Signers ({}):", definition.signers.len()));
    for (idx, signer) in definition.signers.iter().enumerate() {
        let proposer_tag = if signer.is_proposer {
            "  [PROPOSER]"
        } else {
            ""
        };
        let detail = match signer.kind {
            RuleProposalSignerKind::Delegated => {
                let address = signer.address.as_deref().unwrap_or("<missing address>");
                format!("Delegated  {}", esc(address))
            }
            RuleProposalSignerKind::External => {
                let verifier = signer.verifier.as_deref().unwrap_or("<missing verifier>");
                let pubkey_hex = signer
                    .pubkey_data
                    .as_deref()
                    .map_or_else(|| "<none>".to_owned(), stellar_agent_core::hex::encode);
                format!("External   verifier={} pubkey={pubkey_hex}", esc(verifier))
            }
        };
        lines.push(format!("    [{idx}] {detail}{proposer_tag}"));
    }

    if definition.policies.is_empty() {
        lines.push("  Policies:          (none)".to_owned());
    } else {
        lines.push(format!("  Policies ({}):", definition.policies.len()));
        for (idx, policy) in definition.policies.iter().enumerate() {
            let detail = match try_decode_spending_limit_params(&policy.params_xdr_b64) {
                Some(decoded) => {
                    // The limit is an i128 on chain. One outside i64 is shown in stroops only.
                    let limit_display = match i64::try_from(decoded.limit_stroops) {
                        Ok(stroops_i64) => format!(
                            "{} XLM ({} stroops)",
                            StellarAmount::from_stroops(stroops_i64).as_xlm_decimal_string(),
                            decoded.limit_stroops
                        ),
                        Err(_) => format!("{} stroops", decoded.limit_stroops),
                    };
                    format!(
                        "spending-limit: {limit_display} / {} ledgers",
                        decoded.period_ledgers
                    )
                }
                // The raw parameters, because a byte count says nothing about what is attested.
                None => format!("(raw XDR params) {}", esc(&policy.params_xdr_b64)),
            };
            lines.push(format!(
                "    [{idx}] {policy_address}  {detail}",
                policy_address = esc(&policy.policy_address)
            ));
        }
    }

    lines.push(format!(
        "  Auth rule IDs:     {:?}",
        definition.auth_rule_ids
    ));

    if definition.accept_mutable_verifier {
        lines.push(
            "  WARNING: accept_mutable_verifier is set — a mutable verifier/policy \
             contract will NOT block install."
                .to_owned(),
        );
    }
    if definition.accept_unknown_verifier {
        lines.push(
            "  WARNING: accept_unknown_verifier is set — an unrecognized \
             verifier/policy wasm hash will NOT block install."
                .to_owned(),
        );
    }

    lines.join("\n")
}

/// Writes the approval summary to `out`.
///
/// A payment, claim or trustline is rendered from its envelope through [`classic_entry_summary`],
/// not from the stored summary fields. An entry that fails the check is shown as inconsistent. Text
/// that this command did not produce passes through [`render::escape_for_terminal`], so it cannot
/// control the terminal.
#[allow(
    clippy::too_many_lines,
    reason = "one arm per approval kind, each rendering every field it consents to"
)]
pub(super) fn write_summary(
    entry: &PendingApproval,
    context: &stellar_agent_core::approval::ApprovalContext,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    use render::escape_for_terminal as esc;

    writeln!(out, "  Profile:           {}", esc(&context.profile_name))?;
    writeln!(out, "  Network:           {}", esc(&context.chain_id))?;
    writeln!(out, "  Endpoint:          {}", esc(&context.endpoint_host))?;
    writeln!(
        out,
        "  Signer:            {}",
        esc(context
            .signer_account
            .as_deref()
            .unwrap_or("(not enrolled)"))
    )?;
    let classic = match stellar_agent_core::approval::verify_entry_terms(&entry.kind) {
        Ok(()) => classic_entry_summary(&entry.kind),
        Err(error) => Some(Err(error)),
    };
    if let Some(Ok(summary)) = &classic {
        writeln!(out, "  Source:            {}", esc(&summary.source))?;
    }
    if let Some(reason) = &entry.reason {
        writeln!(out, "Reason: {}", esc(reason))?;
    }
    let created = unix_ms_to_rfc3339(entry.created_at_unix_ms);
    let expires = unix_ms_to_rfc3339(entry.expires_at_unix_ms);

    let kind = esc(ApprovalKind::shown_name(entry.kind.kind_name()));

    let body = match (&entry.kind, classic) {
        (_, Some(Err(error))) => format!(
            "  Kind:              {kind}\n  \
             INCONSISTENT:      {}\n  \
             {}\n  \
             To reject it, run `stellar-agent approve serve --profile {}`.",
            esc(&error.message()),
            stellar_agent_approval_ui::INCONSISTENT_MESSAGE,
            esc(&context.profile_name),
        ),
        (_, Some(Ok(summary))) => {
            let fee = summary.fee_stroops;
            let seq = summary.seq_num;
            let memo = esc(&summary.memo.display());
            match &summary.operation {
                ClassicOperation::Payment {
                    destination,
                    asset,
                    amount_stroops,
                } => {
                    format!(
                        "  To:                {to}\n{base}  \
                         Amount:            {amount}\n  \
                         Asset:             {asset}\n  \
                         Memo:              {memo}\n  \
                         Simulated fee:     {fee} stroops\n  \
                         Simulated seq num: {seq}",
                        to = esc(destination),
                        base = base_account_line(destination),
                        amount = stroop_amount(*amount_stroops, asset),
                        asset = esc(asset),
                    )
                }
                ClassicOperation::PathPayment {
                    destination,
                    send_asset,
                    send_amount_stroops,
                    dest_asset,
                    dest_amount_stroops,
                } => {
                    format!(
                        "  Kind:              path payment\n  \
                         To:                {to}\n{base}  \
                         Amount:            {amount} at most\n  \
                         Asset:             {asset}\n  \
                         Receives:          {receives} at least\n  \
                         Receives asset:    {receives_asset}\n  \
                         Memo:              {memo}\n  \
                         Simulated fee:     {fee} stroops\n  \
                         Simulated seq num: {seq}",
                        to = esc(destination),
                        base = base_account_line(destination),
                        amount = stroop_amount(*send_amount_stroops, send_asset),
                        asset = esc(send_asset),
                        receives = stroop_amount(*dest_amount_stroops, dest_asset),
                        receives_asset = esc(dest_asset),
                    )
                }
                ClassicOperation::CreateAccount {
                    destination,
                    starting_balance_stroops,
                } => {
                    format!(
                        "  To:                {to}\n  \
                         Amount:            {amount}\n  \
                         Asset:             XLM\n  \
                         Memo:              {memo}\n  \
                         Simulated fee:     {fee} stroops\n  \
                         Simulated seq num: {seq}",
                        to = esc(destination),
                        amount = stroop_amount(*starting_balance_stroops, "XLM"),
                    )
                }
                ClassicOperation::ChangeTrust {
                    asset_code,
                    asset_issuer,
                    limit_stroops,
                } => {
                    format!(
                        "  Kind:              trustline change (ChangeTrust)\n  \
                         Account:           {holder}\n  \
                         Asset:             {code}:{issuer}\n  \
                         Limit:             {limit}\n  \
                         Memo:              {memo}\n  \
                         Simulated fee:     {fee} stroops\n  \
                         Simulated seq num: {seq}",
                        holder = esc(&summary.source),
                        code = esc(asset_code),
                        issuer = esc(asset_issuer),
                        limit = esc(&format_trustline_limit(*limit_stroops, asset_code)),
                    )
                }
                ClassicOperation::ClaimClaimableBalance {
                    balance_id_hex72,
                    balance_id_strkey,
                } => format!(
                    "  Kind:              {kind}\n  \
                     Balance ID:        {strkey}\n  \
                     Balance ID (hex):  {hex}\n  \
                     Asset:             {CLAIM_VALUE_NOTE}\n  \
                     Amount:            {CLAIM_VALUE_NOTE}\n  \
                     Memo:              {memo}\n  \
                     Simulated fee:     {fee} stroops\n  \
                     Simulated seq num: {seq}",
                    strkey = esc(balance_id_strkey),
                    hex = esc(balance_id_hex72),
                ),
                ClassicOperation::SacTransfer {
                    destination,
                    asset,
                    amount_stroops,
                    ..
                } => {
                    let fees: String = crate::common::intent_summary::contract_fee_parts(&summary)
                        .into_iter()
                        .map(|(label, fee)| format!("  {:<19}{fee}\n", format!("{label}:")))
                        .collect();
                    format!(
                        "  Kind:              contract payment\n  \
                         To:                {to}\n  \
                         Amount:            {amount}\n  \
                         Asset:             {asset}\n  \
                         Memo:              {memo}\n\
                         {fees}  \
                         Simulated seq num: {seq}",
                        to = esc(destination),
                        amount = stroop_amount(*amount_stroops, asset),
                        asset = esc(asset),
                    )
                }
                other => format!(
                    "  Kind:              {kind}\n  \
                     Terms:             this build cannot show this operation ({other:?})"
                ),
            }
        }
        (
            ApprovalKind::SignWithPasskey {
                smart_account_redacted,
                rule_ids,
                ..
            },
            None,
        ) => {
            format!(
                "  Kind:              SignWithPasskey\n  \
                 Smart account:     {}\n  \
                 Rule IDs:          {rule_ids:?}",
                esc(smart_account_redacted)
            )
        }
        (
            ApprovalKind::RegisterPasskey {
                smart_account_redacted,
                rule_ids,
                ..
            },
            None,
        ) => format!(
            "  Kind:              RegisterPasskey\n  \
             Smart account:     {}\n  \
             Rule IDs:          {rule_ids:?}",
            esc(smart_account_redacted)
        ),
        (ApprovalKind::Rejected { original_kind_name }, None) => format!(
            "  Kind:              Rejected ({})",
            esc(ApprovalKind::shown_name(original_kind_name))
        ),
        (
            ApprovalKind::Consumed {
                original_kind_name, ..
            },
            None,
        ) => format!(
            "  Kind:              Spent ({})",
            esc(ApprovalKind::shown_name(original_kind_name))
        ),
        (
            ApprovalKind::ToolsetFirstInvokeGate {
                toolset_name,
                install_id,
                package_version,
                package_shasum,
                capability,
                destination,
                asset,
                amount_min_stroops,
                amount_max_stroops,
            },
            None,
        ) => {
            // The full destination with the base account of an M address, because the grant covers
            // exactly that address.
            format!(
                "  Kind:              {kind}\n  \
                 Toolset:           {toolset}\n  \
                 Version:           {version}\n  \
                 Package SHA-256:   {shasum_short}\n  \
                 Install identity:  {install_id}\n  \
                 Capability:        {capability}\n  \
                 Destination:       {dest}\n{base}  \
                 Asset:             {asset_text}\n  \
                 Amount max:        {amount_max}\n  \
                 Amount min:        {amount_min}",
                toolset = esc(toolset_name),
                version = esc(package_version),
                shasum_short = esc(&package_shasum
                    .chars()
                    .take(PACKAGE_SHASUM_DISPLAY_LEN)
                    .collect::<String>()),
                install_id = esc(install_id),
                capability = esc(capability),
                dest = esc(destination),
                base = base_account_line(destination),
                asset_text = esc(asset),
                amount_max = stroop_amount(*amount_max_stroops, asset),
                amount_min = stroop_amount(*amount_min_stroops, asset),
            )
        }
        (
            ApprovalKind::TrustlineClawbackOptIn {
                network,
                code,
                issuer,
            },
            None,
        ) => {
            format!(
                "  Kind:              {kind}\n  \
                 Network:           {}\n  \
                 Asset code:        {}\n  \
                 Issuer:            {}\n  \
                 WARNING: This issuer has AUTH_CLAWBACK_ENABLED set.\n    \
                 The issuer may reclaim tokens from this trustline.",
                esc(network),
                esc(code),
                esc(issuer)
            )
        }
        (
            ApprovalKind::RuleProposalSimulated {
                smart_account_redacted,
                chain_id,
                definition,
                proposal_sha256,
                ..
            },
            None,
        ) => {
            let digest_hex = stellar_agent_core::hex::encode(proposal_sha256);
            format!(
                "  Kind:              RuleProposalSimulated\n  \
                 Smart account:     {}\n  \
                 Chain ID:          {}\n\
                 {body}\n  \
                 Proposal digest:   {digest_hex}",
                esc(smart_account_redacted),
                esc(chain_id),
                body = render_rule_proposal_definition(definition),
            )
        }
        (
            ApprovalKind::MppChargeSimulated {
                profile,
                chain_id,
                payer,
                transport,
                authority,
                target,
                amount,
                currency,
                recipient,
                challenge_expires_at_unix,
                simulated_fee_stroops,
                ..
            },
            None,
        ) => format!(
            "  Kind:              {kind}\n  \
             Profile:           {}\n  \
             Network:           {}\n  \
             Payer:             {}\n  \
             Transport:         {}\n  \
             Authority:         {}\n  \
             Target:            {}\n  \
             Amount:            {} base units of the token contract\n  \
             Token contract:    {}\n  \
             Recipient:         {}\n  \
             Challenge expires: {challenge_expires_at_unix} (Unix seconds)\n  \
             Simulated fee:     {simulated_fee_stroops} stroops ({})",
            esc(profile),
            esc(chain_id),
            esc(payer),
            esc(transport),
            esc(authority),
            esc(target),
            esc(amount),
            esc(currency),
            esc(recipient),
            stellar_agent_approval_ui::SIMULATED_FEE_NOTE,
        ),
        (
            ApprovalKind::X402Payment {
                root_invocation_xdr,
                home_domain,
                ..
            },
            None,
        ) => {
            let details = stellar_agent_core::approval::x402_entry_terms(root_invocation_xdr)
                .map_or_else(
                    |error| format!("  {}", esc(&error.message())),
                    |terms| {
                        format!(
                            "  Payee:             {}\n  \
                             Amount:            {} base units of the token contract\n  \
                             Asset:             {}",
                            terms.payee, terms.amount, terms.asset
                        )
                    },
                );
            format!(
                "  Kind:              {kind}\n{details}\n  Home domain:       {}",
                esc(home_domain.as_deref().unwrap_or("none"))
            )
        }
        _ => {
            // A newer kind. It cannot be attested, so the operator learns that its terms are not
            // shown.
            format!(
                "  Kind:              {kind}\n  \
                 Terms:             this build cannot show the terms of this kind"
            )
        }
    };

    let summary = format!(
        "\nPending approval\n\
         \n\
         {indent}Approval ID:       {nonce}\n\
         {body}\n\
         {indent}Created at:        {created}\n\
         {indent}Expires at:        {expires}\n",
        indent = "  ",
        nonce = esc(&entry.approval_nonce),
        body = body,
        created = created,
        expires = expires,
    );

    write!(out, "{summary}")
}

/// Stands for the asset and the amount: a claim transaction names the balance by its id only.
const CLAIM_VALUE_NOTE: &str = "not part of the signed claim transaction";

/// The extra line for a muxed destination, or an empty string.
fn base_account_line(destination: &str) -> String {
    stellar_agent_core::payment_accounts::PaymentAccount::parse(destination)
        .ok()
        .filter(|account| account.muxed_id().is_some())
        .map(|account| format!("  Base account:      {}\n", account.base_account()))
        .unwrap_or_default()
}

/// Writes the summary to stderr, also with `--yes`, so that the terminal keeps a record.
fn render_summary(
    entry: &PendingApproval,
    context: &stellar_agent_core::approval::ApprovalContext,
) -> std::io::Result<()> {
    let mut rendered = Vec::new();
    write_summary(entry, context, &mut rendered)?;
    show_summary(&rendered)
}

/// Asks on stderr and reads one line. Everything except `y` or `yes` is a denial, also the end of
/// the input and a read error.
#[cfg(not(test))]
fn prompt_yn() -> bool {
    use std::io::BufRead as _;

    #[allow(
        clippy::print_stderr,
        reason = "CLI binary intentional user output: y/n prompt on stderr"
    )]
    {
        eprint!("Approve? [y/N]: ");
    }
    let _ = std::io::stderr().flush();

    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) => false, // EOF
        Ok(_) => {
            let trimmed = line.trim().to_ascii_lowercase();
            trimmed == "y" || trimmed == "yes"
        }
        Err(_) => false, // I/O error → deny
    }
}

#[cfg(test)]
thread_local! {
    static QUESTION: std::cell::RefCell<Option<Box<dyn FnOnce() -> bool>>> =
        const { std::cell::RefCell::new(None) };
}

/// The question of a unit test, which has no terminal: the double in
/// `QUESTION` answers it once, and without one the answer is no.
#[cfg(test)]
fn prompt_yn() -> bool {
    QUESTION.take().is_some_and(|answer| answer())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    #[test]
    fn approve_reports_the_store_refusal_code() {
        let error = stellar_agent_core::approval::attest::record_error(
            &stellar_agent_core::approval::ApprovalError::WrongKind {
                expected: "PaymentSimulated",
                actual: "SignWithPasskey",
            },
        );
        let value = serde_json::to_value(super::Envelope::<()>::err(&error)).unwrap();
        assert_eq!(value["error"]["code"], "approval.wrong_kind");
    }

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use clap::Parser;
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_core::approval::{
        ApprovalKind, ConsentAudit, DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore,
        attestation::compute_attestation_v4, decode_sha256_hex, fixtures,
        process_uid_for_attestation,
    };
    use stellar_agent_core::error::AuthError;
    use stellar_agent_core::profile::schema::KeyringEntryRef;
    use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
    use tempfile::TempDir;

    fn park(
        fixture: &stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        entry: &PendingApproval,
    ) -> stellar_agent_network::policy_state::WireApproval {
        let mut pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
        pending
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        drop(pending);
        crate::common::approval_fixture::open_record(fixture.name(), fixture.profile(), entry)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn approve_local_protected_testnet_uses_presence_in_both_builds() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_agent_core::profile::caip2::Caip2;
        for (operator, name, kind) in [
            (false, "local-cli-private", ApprovedKind::Payment),
            (true, "local-cli-operator", ApprovedKind::Payment),
            (false, "local-cli-x402", ApprovedKind::X402Payment),
        ] {
            let fixture = ProtectedConsentFixture::on_chain(name, Caip2::Testnet);
            let _unpublished = stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(fixture.name());
            let key = &fixture.profile().audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            let entry = fixture.entry(kind, DEFAULT_TTL_MS);
            park(&fixture, &entry);
            let window = PersistedWindowStore::for_profile(fixture.name());
            let status = ApprovalStatus::new(&window, fixture.profile());
            let _driver = crate::common::presence::listener_driver::install_for_reference(
                &crate::common::approval_fixture::business_id(&entry.approval_nonce),
            );
            crate::common::render::take_rendered_for_test();
            let result = run(RunArgs {
                id: Some(entry.approval_nonce.clone()),
                profile: Some(fixture.name().into()),
                yes: false,
                open_by_operator: operator,
            })
            .await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(result, 0, "{output:?}");
            assert_eq!(output[0]["data"]["presence"]["method"], "webauthn_uv");
            let pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
            assert_eq!(
                pending
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                5
            );
            assert!(
                status
                    .find_by_nonce(&entry.approval_nonce)
                    .unwrap()
                    .unwrap()
                    .record
                    .consent
                    .is_some()
            );
        }
    }

    #[cfg(feature = "test-helpers")]
    mod durable {
        #![allow(clippy::panic, reason = "crash simulation and test assertions")]

        mod publication;

        use super::*;
        use crate::common::presence::driver;
        use crate::common::test_support::key_wait::{
            KeyWait, assert_locks_free, assert_store_free, change_entry,
        };
        use sha2::Digest as _;
        use std::path::PathBuf;
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_agent_network::policy_state::store::commit_faults::{
            COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
            observe_commit,
        };
        use stellar_agent_network::policy_state::{
            ApprovalRecorder, OperationAudit, RowProvenance, WireApproval, approvals::facade_calls,
        };

        struct Rows;
        impl OperationAudit for Rows {
            fn append(
                &mut self,
                _: stellar_agent_core::audit_log::AuditEntry,
            ) -> Result<(), String> {
                Ok(())
            }
        }

        /// Removes the answer in `QUESTION` when dropped.
        struct QuestionGuard;
        impl Drop for QuestionGuard {
            fn drop(&mut self) {
                QUESTION.set(None);
            }
        }

        /// Runs `answer` for the next question on this thread.
        fn answer_next(answer: impl FnOnce() -> bool + 'static) -> QuestionGuard {
            QUESTION.set(Some(Box::new(answer)));
            QuestionGuard
        }

        /// A consent fixture with an audit chain key, opted out of every
        /// kind's enforcement.
        fn fixture(
            name: &str,
        ) -> crate::common::unenforced_fixture::Unenforced<ProtectedConsentFixture> {
            let fixture = ProtectedConsentFixture::new(name);
            let key = &fixture.profile().audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            let name = fixture.name().to_owned();
            crate::common::unenforced_fixture::Unenforced::new(fixture, &name)
        }

        fn record(fixture: &ProtectedConsentFixture, nonce: &str) -> WireApproval {
            ApprovalStatus::new(
                &PersistedWindowStore::for_profile(fixture.name()),
                fixture.profile(),
            )
            .find_by_nonce(nonce)
            .unwrap()
            .unwrap()
            .record
        }

        fn stored(fixture: &ProtectedConsentFixture, nonce: &str) -> PendingApproval {
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .get(nonce)
                .unwrap()
                .clone()
        }

        async fn invoke(name: &str, nonce: &str, yes: bool) -> (i32, serde_json::Value) {
            crate::common::render::take_rendered_for_test();
            let code = run(RunArgs {
                id: Some(nonce.to_owned()),
                profile: Some(name.to_owned()),
                yes,
                open_by_operator: false,
            })
            .await;
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "one terminal envelope");
            (code, rendered[0].clone())
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn approve_run_records_durable_consent() {
            for kind in 0..4 {
                let fixture = fixture(&format!("approve-durable-{kind}"));
                let uid = process_uid_for_attestation().unwrap();
                let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
                let issuer = stellar_strkey::ed25519::PublicKey([2; 32]).to_string();
                let entry = match kind {
                    0 => fixture.payment(300_000),
                    1 => fixtures::claim_pending(
                        &source,
                        [3; 32],
                        Some(("XLM", 10)),
                        100,
                        7,
                        uid,
                        300_000,
                    ),
                    2 => fixtures::trustline_pending(
                        &source,
                        "USD",
                        &issuer,
                        Some(10),
                        100,
                        7,
                        uid,
                        3_600_000,
                    ),
                    _ => PendingApproval::new_x402_pending(
                        &sha2::Sha256::digest(
                            fixture.profile().chain_id.network_passphrase().as_bytes(),
                        )
                        .into(),
                        &stellar_agent_test_support::xdr_fixtures::destination_transfer(
                            stellar_xdr::ScAddress::Account(stellar_xdr::AccountId(
                                stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                                    [5; 32],
                                )),
                            )),
                        ),
                        None,
                        uid,
                        3_600_000,
                    )
                    .unwrap(),
                };
                let before = park(&fixture, &entry);
                let late = (before.kind == ApprovedKind::X402Payment).then(|| {
                    stellar_agent_core::approval::protected_fixtures::late_consent_clock(&entry)
                });
                let _driver = driver::install(driver::fixture_credential());
                let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                assert_eq!(code, 0, "{output}");
                let after = record(&fixture, &entry.approval_nonce);
                assert!(after.consent.is_some(), "success requires durable consent");
                assert_eq!(after.operation_id, before.operation_id);
                assert_eq!(after.subject, before.subject);
                let consent = after.consent.unwrap();
                let attested = stored(&fixture, &entry.approval_nonce);
                let receipt = attested.mainnet_presence.clone().unwrap();
                assert_eq!(consent.consent_at_ms, receipt.verified_at_unix_ms());
                assert_eq!(
                    consent.execution_expires_at_ms,
                    consent.consent_at_ms + before.rule_ttl_ms.min(900_000)
                );
                if let Some((at, _)) = late {
                    assert_eq!(consent.consent_at_ms, at);
                    assert!(consent.execution_expires_at_ms > before.waiting_expires_at_ms);
                }
                let end = before
                    .waiting_expires_at_ms
                    .min(consent.execution_expires_at_ms);
                assert_eq!(output["data"]["execution_expires_at_ms"], end);
                assert_eq!(
                    output["data"]["execution_expires_at_utc"],
                    stellar_agent_core::timefmt::unix_ms_to_rfc3339(end)
                );
                let payload = consent.payload.unwrap();
                assert_eq!(payload.receipt, receipt);
                assert_eq!(payload.process_uid, attested.process_uid);
                assert_eq!(
                    attested.decoded_attestation_blob(),
                    Some(payload.attestation)
                );
                assert!(output["data"].get("approval_attestation").is_none());
                assert_eq!(payload.row_provenance, Some(RowProvenance::Written));
                assert_eq!(payload.outbox_row, None);
                assert_eq!(consent_rows(fixture.profile()).len(), 1);
                assert_eq!(driver::ceremonies().len(), 1);
            }
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_consented_repeat_neither_reverifies_nor_commits() {
            let fixture = fixture("approve-consented-repeat");
            let entry = fixture.payment(300_000);
            park(&fixture, &entry);
            let _driver = driver::install(driver::fixture_credential());
            assert_eq!(
                invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                0
            );
            let key = &fixture.profile().attestation_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            let attested = stored(&fixture, &entry.approval_nonce);
            let original = std::fs::read_to_string(fixture.store_path()).unwrap();
            let changed = original.replace(
                attested.attestation_blob_b64.as_ref().unwrap(),
                &URL_SAFE_NO_PAD.encode([0; 32]),
            );
            assert_ne!(original, changed);
            std::fs::write(fixture.store_path(), &changed).unwrap();
            let window = PersistedWindowStore::for_profile(fixture.name());
            let before = std::fs::read(window.path()).unwrap();
            let commits = std::rc::Rc::new(std::cell::Cell::new(0));
            let seen = commits.clone();
            let observed = observe_commit(move |_| seen.set(seen.get() + 1));
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            drop(observed);
            assert_eq!(code, 1);
            assert_eq!(
                output["error"]["code"], "approval.already_attested",
                "a consented repeat does not reverify the inbox attestation"
            );
            assert_eq!(
                output["error"]["message"],
                "this approval was already given; `stellar-agent approve status` shows whether it still counts. \
                If its reason is `attestation_invalid`, check the status of the action first; when nothing was sent, \
                the agent prepares it again, on a protected profile with another business_id"
            );
            assert_eq!(commits.get(), 0, "a consented repeat attempts no commit");
            assert_eq!(std::fs::read(window.path()).unwrap(), before);
            assert_eq!(
                std::fs::read_to_string(fixture.store_path()).unwrap(),
                changed
            );
            assert_eq!(driver::ceremonies().len(), 1);
            assert_eq!(consent_rows(fixture.profile()).len(), 1);
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_refuses_a_value_entry_without_a_record_before_presence() {
            let fixture = fixture("approve-missing-record");
            let entry = fixture.payment(300_000);
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
            let _driver = driver::install(driver::fixture_credential());
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            assert_eq!(code, 1);
            assert_eq!(
                output["error"]["code"], "approval.not_found",
                "missing records refuse before presence"
            );
            assert!(driver::ceremonies().is_empty());
            assert!(consent_rows(fixture.profile()).is_empty());
            assert!(
                stored(&fixture, &entry.approval_nonce)
                    .attestation_blob_b64
                    .is_none()
            );
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_revocation_during_presence_precedes_the_row() {
            let fixture = fixture("approve-presence-revocation");
            let entry = fixture.payment(300_000);
            let pending = park(&fixture, &entry);
            let window = PersistedWindowStore::for_profile(fixture.name());
            let profile = fixture.profile().clone();
            let mut credential = driver::fixture_credential();
            let _driver = driver::install(Box::new(move |ceremony| {
                ApprovalRecorder::new(&window, &profile, &mut Rows, "revoke-during-presence")
                    .revoke(pending.id)
                    .unwrap();
                credential(ceremony)
            }));
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            assert_eq!(code, 1);
            assert_eq!(
                output["error"]["code"], "approval.revoked",
                "revocation during presence refuses before attestation"
            );
            assert!(
                consent_rows(fixture.profile()).is_empty(),
                "revocation writes no consent row"
            );
            assert!(
                stored(&fixture, &entry.approval_nonce)
                    .attestation_blob_b64
                    .is_none()
            );
            assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
            assert_eq!(driver::ceremonies().len(), 1);
        }

        /// A revocation that commits while the consent waits for the audit log
        /// refuses with no row written or queued. The consent holds no policy
        /// guard here, because the guard of `approve --id` keeps a revocation out.
        #[tokio::test]
        #[serial]
        async fn a_revocation_during_the_log_wait_refuses_without_a_row() {
            let fixture = fixture("approve-log-wait-revocation");
            let entry = fixture.payment(300_000);
            let pending = park(&fixture, &entry);
            let context = ApprovalContext::from_profile(fixture.name(), fixture.profile());
            let authority = PresenceApprovalAuthority::for_profile(fixture.name()).unwrap();
            let _driver = driver::install(driver::fixture_credential());
            let presence = acquire_presence_with_mode(
                &entry,
                &context,
                &authority,
                &fixture.store_path(),
                None,
                OpenMode::Private,
            )
            .await
            .unwrap();
            let policy = fixture.current_policy();
            let _server = draining_server(fixture.name(), fixture.profile());
            let window = PersistedWindowStore::for_profile(fixture.name());
            let profile = fixture.profile().clone();
            stellar_agent_core::audit_log::outbox::test_seam::change_during_wait(
                &fixture.audit_path(),
                move || {
                    ApprovalRecorder::new(&window, &profile, &mut Rows, "revoke-during-log-wait")
                        .revoke(pending.id)
                        .unwrap();
                },
            )
            .unwrap();
            let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
            let error = record_consent(
                &mut store,
                &entry,
                &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
                &context,
                fixture.profile(),
                ConsentAuthorization::Presence {
                    presence,
                    policy: &policy,
                },
                None,
            )
            .unwrap_err();
            assert_eq!(error.code(), "approval.revoked");
            assert_nothing_persisted(&store, &entry.approval_nonce);
            assert!(consent_rows(fixture.profile()).is_empty());
            assert_eq!(inspect_outbox(&fixture.audit_path()).unwrap().pending, 0);
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_success_follows_the_durable_commit() {
            for point in [COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_AFTER_COUNTER] {
                let fixture = fixture(&format!("approve-commit-{point}"));
                let entry = fixture.payment(300_000);
                park(&fixture, &entry);
                let _driver = driver::install(driver::fixture_credential());
                let path = fixture.store_path();
                let observed = observe_commit(move |_| {
                    assert!(
                        PendingApprovalStore::open(path.clone()).is_ok(),
                        "inbox is released at commit"
                    );
                    assert!(
                        crate::common::render::take_rendered_for_test().is_empty(),
                        "commit precedes rendering"
                    );
                });
                let fault = arm_accounting_fault(point);
                let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                drop(fault);
                drop(observed);
                assert_eq!(code, 1, "a failed commit refuses success");
                assert_eq!(output["error"]["code"], "submission.record_unavailable");
                assert!(output.get("data").is_none());
                assert!(
                    stored(&fixture, &entry.approval_nonce)
                        .attestation_blob_b64
                        .is_some()
                );
                assert_eq!(
                    record(&fixture, &entry.approval_nonce).consent.is_some(),
                    point == COMMIT_FAULT_AFTER_COUNTER
                );
                let (retry, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                assert_eq!(retry, 1);
                assert_eq!(output["error"]["code"], "approval.already_attested");
                assert!(record(&fixture, &entry.approval_nonce).consent.is_some());
                assert_eq!(driver::ceremonies().len(), 1);
                assert_eq!(consent_rows(fixture.profile()).len(), 1);
            }
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn approve_run_recovers_an_attested_entry_without_a_ceremony() {
            for offset in [-1_i64, 5_000, 4_000_000] {
                let fixture = fixture(&format!("approve-recover-{offset}"));
                let entry = fixture.payment(300_000);
                park(&fixture, &entry);
                let _driver = driver::install(driver::fixture_credential());
                let fault = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
                assert_eq!(
                    invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                    1
                );
                drop(fault);
                let attested = stored(&fixture, &entry.approval_nonce);
                let receipt = attested.mainnet_presence.as_ref().unwrap();
                let expected = load_and_validate_entry(
                    &PendingApprovalStore::open(fixture.store_path()).unwrap(),
                    &entry.approval_nonce,
                    &ApproverIdentity::OsUid(entry.process_uid.clone()),
                    &[],
                )
                .unwrap_err();
                let expected = serde_json::to_value(Envelope::<()>::err(&expected)).unwrap();
                let clock = stellar_agent_network::clock::set_now_ms_for_test(
                    receipt
                        .verified_at_unix_ms()
                        .checked_add_signed(offset)
                        .unwrap(),
                );
                let before = std::fs::read(fixture.store_path()).unwrap();
                let path = fixture.store_path();
                let commits = std::rc::Rc::new(std::cell::Cell::new(0));
                let observed_commits = commits.clone();
                let observed = observe_commit(move |_| {
                    assert!(
                        PendingApprovalStore::open(path.clone()).is_ok(),
                        "recovery releases the inbox before durable commit"
                    );
                    observed_commits.set(observed_commits.get() + 1);
                });
                let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                drop(observed);
                assert!(commits.get() > 0, "recovery reaches durable commit");
                assert_eq!(code, 1);
                assert_eq!(
                    serde_json::to_string(&output["error"]).unwrap(),
                    serde_json::to_string(&expected["error"]).unwrap()
                );
                let consent = record(&fixture, &entry.approval_nonce)
                    .consent
                    .expect("recovery records consent");
                assert_eq!(
                    consent.consent_at_ms,
                    receipt.verified_at_unix_ms(),
                    "recovery keeps the receipt clock"
                );
                assert_eq!(
                    consent.execution_expires_at_ms,
                    receipt.verified_at_unix_ms() + 300_000
                );
                if offset < 300_000 {
                    let payload = consent.payload.unwrap();
                    assert_eq!(payload.receipt, *receipt);
                    assert_eq!(payload.row_provenance, Some(RowProvenance::Recovered));
                    assert_eq!(payload.outbox_row, None);
                }
                let window = PersistedWindowStore::for_profile(fixture.name());
                let bytes = std::fs::read(window.path()).unwrap();
                assert_eq!(
                    invoke(fixture.name(), &entry.approval_nonce, false).await.1["error"],
                    expected["error"]
                );
                assert_eq!(
                    std::fs::read(window.path()).unwrap(),
                    bytes,
                    "repeat writes no generation"
                );
                assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
                assert_eq!(driver::ceremonies().len(), 1);
                assert_eq!(consent_rows(fixture.profile()).len(), 1);
                let view = ApprovalStatus::new(&window, fixture.profile())
                    .find_by_nonce(&entry.approval_nonce)
                    .unwrap()
                    .unwrap();
                assert_eq!(view.expired, offset >= 300_000);
                drop(clock);
            }
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_recovery_installs_the_keyring_before_reading() {
            use stellar_agent_test_support::env_guard::ScopedEnvVar;

            let fixture = fixture("approve-keyring-recovery");
            let entry = fixture.payment(300_000);
            park(&fixture, &entry);
            let credentials: Vec<_> = KeyringEntry::search(&std::collections::HashMap::new())
                .unwrap()
                .into_iter()
                .filter_map(|entry| {
                    entry.get_secret().ok().map(|secret| {
                        (
                            entry.get_specifiers().unwrap(),
                            zeroize::Zeroizing::new(secret),
                        )
                    })
                })
                .collect();
            let _backend = ScopedEnvVar::new(
                "STELLAR_AGENT_KEYRING_BACKEND",
                Some(std::ffi::OsStr::new("headless-env")),
            );
            let key = URL_SAFE_NO_PAD.encode([42; 32]);
            let _key = ScopedEnvVar::new(
                "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
                Some(std::ffi::OsStr::new(&key)),
            );
            let _store = keyring_mock::DefaultStoreGuard::cleared();
            init_platform_keyring_store().unwrap();
            for ((service, account), secret) in credentials {
                KeyringEntry::new(&service, &account)
                    .unwrap()
                    .set_secret(&secret)
                    .unwrap();
            }
            let _driver = driver::install(driver::fixture_credential());
            let fault = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
            assert_eq!(
                invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                1
            );
            drop(fault);
            assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
            keyring_core::unset_default_store();
            assert!(keyring_core::get_default_store().is_none());
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            assert_eq!(code, 1);
            assert_eq!(
                output["error"]["code"], "approval.already_attested",
                "recovery installs the keyring before its first window read"
            );
            assert!(record(&fixture, &entry.approval_nonce).consent.is_some());
            assert_eq!(driver::ceremonies().len(), 1);
            assert_eq!(consent_rows(fixture.profile()).len(), 1);
        }

        fn edit_record(fixture: &ProtectedConsentFixture, edit: impl FnOnce(&mut WireApproval)) {
            use hmac::{KeyInit as _, Mac as _};

            let window = PersistedWindowStore::for_profile(fixture.name());
            let bytes = std::fs::read(window.path()).unwrap();
            let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
            assert!(wire.get("prepared").is_none());
            let mut record: WireApproval =
                serde_json::from_value(wire["approvals"]["records"][0].clone()).unwrap();
            let original = serde_json::to_string(&record).unwrap();
            edit(&mut record);
            let body = std::str::from_utf8(&bytes[32..]).unwrap();
            assert!(body.contains(&original));
            let body = body.replace(&original, &serde_json::to_string(&record).unwrap());
            let key = stellar_agent_network::keyring::load_hmac_key_32(
                &fixture.profile().policy_window_state_key_id,
            )
            .unwrap();
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key[..]).unwrap();
            mac.update(b"stellar-agent-policy-window/v1/body\0");
            mac.update(body.as_bytes());
            let mut authenticated = mac.finalize().into_bytes().to_vec();
            authenticated.extend_from_slice(body.as_bytes());
            std::fs::write(window.path(), authenticated).unwrap();
            let key_ref = &fixture.profile().policy_window_state_key_id;
            KeyringEntry::new(
                &key_ref.service,
                &stellar_agent_core::profile::schema::generation_account(&key_ref.account),
            )
            .unwrap()
            .set_password(&serde_json::json!({
                "generation": wire["generation"],
                "body_sha256": stellar_agent_core::hex::encode(&sha2::Sha256::digest(body.as_bytes())),
            }).to_string())
            .unwrap();
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_refuses_invalid_records_before_consent_and_recovery() {
            for recovery in [false, true] {
                for (case, expected) in [
                    ("revoked", "approval.revoked"),
                    ("consumed", "approval.consumed"),
                    ("expired", "approval.expired"),
                    ("kind", "approval.wrong_kind"),
                    ("subject_kind", "approval.wrong_kind"),
                    ("subject", "approval.attestation_invalid"),
                    ("clocks", "approval.attestation_invalid"),
                ] {
                    let fixture = fixture(&format!("approve-invalid-{case}-{recovery}"));
                    let entry = fixture.payment(300_000);
                    park(&fixture, &entry);
                    let _driver = driver::install(driver::fixture_credential());
                    if recovery || case == "consumed" {
                        assert_eq!(
                            invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                            0
                        );
                    }
                    if !recovery && case == "consumed" {
                        let mut inbox = PendingApprovalStore::open(fixture.store_path()).unwrap();
                        inbox.remove(&entry.approval_nonce).unwrap();
                        inbox
                            .insert(entry.clone(), entry.created_at_unix_ms)
                            .unwrap();
                    }
                    edit_record(&fixture, |record| {
                        if recovery && case != "consumed" {
                            record.consent = None;
                        }
                        match case {
                            "revoked" => {
                                record.state = ApprovalState::Revoked;
                                record.revoked_at_ms = Some(record.created_at_ms);
                            }
                            "consumed" => {
                                record.state = ApprovalState::Consumed;
                                record.consumed_at_ms =
                                    Some(record.consent.as_ref().unwrap().consent_at_ms);
                            }
                            "expired" => {
                                record.created_at_ms -= 300_000;
                                record.waiting_expires_at_ms -= 300_000;
                            }
                            "kind" => record.kind = ApprovedKind::Claim,
                            "subject_kind" => {
                                record.subject_kind =
                                    stellar_agent_core::approval::subject::SubjectKind::IntentDigest
                            }
                            "subject" => record.subject = [8; 32],
                            "clocks" => {
                                record.created_at_ms -= 1;
                                record.waiting_expires_at_ms -= 1;
                            }
                            _ => unreachable!(),
                        }
                    });
                    let before = record(&fixture, &entry.approval_nonce);
                    let inbox = std::fs::read(fixture.store_path()).unwrap();
                    let rows = consent_rows(fixture.profile()).len();
                    let ceremonies = driver::ceremonies().len();
                    let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                    assert_eq!(code, 1, "{case}, recovery={recovery}: {output}");
                    assert_eq!(
                        output["error"]["code"], expected,
                        "durable state refuses before consent: {case}, recovery={recovery}"
                    );
                    assert_eq!(
                        consent_rows(fixture.profile()).len(),
                        rows,
                        "refusal writes no consent row"
                    );
                    assert_eq!(
                        driver::ceremonies().len(),
                        ceremonies,
                        "refusal starts no presence ceremony"
                    );
                    assert_eq!(
                        std::fs::read(fixture.store_path()).unwrap(),
                        inbox,
                        "refusal changes no attestation"
                    );
                    assert_eq!(
                        record(&fixture, &entry.approval_nonce),
                        before,
                        "refusal commits no consent"
                    );
                }
            }
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_row_only_crash_reuses_the_nonce() {
            let fixture = fixture("approve-row-crash");
            let entry = fixture.payment(300_000);
            park(&fixture, &entry);
            let _driver = driver::install(driver::fixture_credential());
            stellar_agent_core::approval::attest::consent_test_seam::on_written(
                &fixture.store_path(),
                || {
                    panic!("simulated row-only crash");
                },
            );
            let mut future = Box::pin(invoke(fixture.name(), &entry.approval_nonce, false));
            let crashed = std::future::poll_fn(|cx| {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    std::future::Future::poll(future.as_mut(), cx)
                })) {
                    Ok(std::task::Poll::Ready(_)) => std::task::Poll::Ready(false),
                    Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                    Err(_) => std::task::Poll::Ready(true),
                }
            })
            .await;
            assert!(crashed);
            drop(future);
            AuditWriterRegistry::remove_for_test(fixture.name());
            assert!(
                stored(&fixture, &entry.approval_nonce)
                    .attestation_blob_b64
                    .is_none()
            );
            assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
            assert_eq!(
                invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                0
            );
            assert!(
                record(&fixture, &entry.approval_nonce).consent.is_some(),
                "the retry commits consent"
            );
            assert_eq!(driver::ceremonies().len(), 2);
            let rows = consent_rows(fixture.profile());
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|row| {
                entry
                    .approval_nonce
                    .starts_with(row["nonce_prefix"].as_str().unwrap())
            }));
            assert_eq!(
                PendingApprovalStore::open(fixture.store_path())
                    .unwrap()
                    .snapshot(0)
                    .len(),
                1
            );
        }

        #[tokio::test]
        #[serial]
        async fn contended_approve_run_records_durable_consent_and_queues_the_row() {
            use std::io::{BufRead, Read};
            use std::process::{Command, Stdio};
            if let Some(path) = std::env::var_os("APPROVE_WRITER_CHILD") {
                let path = PathBuf::from(path);
                let lock = |suffix: &str| {
                    let mut name = path.as_os_str().to_owned();
                    name.push(suffix);
                    stellar_agent_core::audit_log::test_helpers::hold_audit_lock(Path::new(&name))
                        .unwrap()
                };
                let _writer = lock(".lock");
                let _drain = lock(".drain.lock");
                std::io::stdout().write_all(b"writer ready\n").unwrap();
                std::io::stdout().flush().unwrap();
                std::io::stdin().read_exact(&mut [0]).unwrap();
                return;
            }
            for (integrated, recover) in [(false, false), (true, false), (true, true)] {
                let fixture = fixture(&format!("approve-contended-{integrated}-{recover}"));
                let _enabled = integrated.then(|| stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(fixture.name(), ApprovedKind::Payment));
                let entry = fixture.payment(300_000);
                park(&fixture, &entry);
                let mut writer = AuditWriter::open(
                    fixture.audit_path(),
                    Some(
                        stellar_agent_network::keyring::keyed_audit_access(
                            fixture.profile(),
                            fixture.name(),
                            stellar_agent_core::audit_log::BindingCheck::Enforce,
                        )
                        .unwrap(),
                    ),
                )
                .unwrap();
                writer.initialize_consent_evidence().unwrap();
                drop(writer);
                let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "commands::approve::run::tests::durable::contended_approve_run_records_durable_consent_and_queues_the_row", "--nocapture"])
                .env("APPROVE_WRITER_CHILD", fixture.audit_path())
                .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
                let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
                loop {
                    let mut line = String::new();
                    assert_ne!(
                        output.read_line(&mut line).unwrap(),
                        0,
                        "child acquires writer locks"
                    );
                    if line.contains("writer ready") {
                        break;
                    }
                }
                let _driver = driver::install(driver::fixture_credential());
                let fault = recover.then(|| arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED));
                let (code, result) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    invoke(fixture.name(), &entry.approval_nonce, false),
                )
                .await
                .expect("queued success never waits for the holder to deliver");
                drop(fault);
                if recover {
                    assert_eq!(code, 1);
                    assert_eq!(result["error"]["code"], "submission.record_unavailable");
                    assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
                    let original = stored(&fixture, &entry.approval_nonce);
                    let (_, retry) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                    assert_eq!(retry["error"]["code"], "approval.already_attested");
                    assert_eq!(
                        record(&fixture, &entry.approval_nonce)
                            .consent
                            .unwrap()
                            .consent_at_ms,
                        original.mainnet_presence.unwrap().verified_at_unix_ms(),
                        "queued recovery retains the original grant clock"
                    );
                } else {
                    assert_eq!(code, 0, "{result}");
                    assert_eq!(result["data"]["audit"], "queued");
                    assert_eq!(result["data"]["audit_code"], "audit.outbox_queued");
                }
                if integrated {
                    let window = PersistedWindowStore::for_profile(fixture.name());
                    let before = std::fs::read(window.path()).unwrap();
                    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
                    let mut changed = store.get(&entry.approval_nonce).unwrap().clone();
                    changed.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode([0; 32]));
                    changed.consent_publication = None;
                    store.remove(&entry.approval_nonce).unwrap();
                    store.insert(changed, entry.created_at_unix_ms).unwrap();
                    drop(store);
                    let observed =
                        observe_commit(|_| panic!("published queued repeats perform no commit"));
                    let (_, repeat) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                    drop(observed);
                    assert_eq!(repeat["error"]["code"], "approval.already_attested");
                    assert_eq!(std::fs::read(window.path()).unwrap(), before);
                    assert_eq!(driver::ceremonies().len(), 1);
                }
                child.stdin.take().unwrap().write_all(&[1]).unwrap();
                assert!(child.wait().unwrap().success());
                let consent = record(&fixture, &entry.approval_nonce)
                    .consent
                    .expect("queued consent commits in this process");
                assert_eq!(
                    consent.delivery,
                    integrated.then(|| {
                        stellar_agent_network::policy_state::approvals::ConsentDeliveryV1::queued(
                            record(&fixture, &entry.approval_nonce).id,
                        )
                    }),
                    "queued success commits authenticated delivery"
                );
                let payload = consent.payload.unwrap();
                let reference = payload
                    .outbox_row
                    .expect("queued reference stays in the durable record");
                assert_eq!(payload.row_provenance, None);
                crate::common::approval_fixture::assert_last_queued_row(
                    &fixture.audit_path(),
                    &reference,
                );
                assert!(consent_rows(fixture.profile()).is_empty());
                assert_eq!(inspect_outbox(&fixture.audit_path()).unwrap().pending, 1);
                if integrated {
                    let mut writer = crate::common::approval_fixture::keyed_writer(
                        fixture.profile(),
                        fixture.name(),
                    );
                    writer.drain_outbox().unwrap();
                    assert_eq!(consent_rows(fixture.profile()).len(), 1);
                    assert!(
                        writer
                            .outbox_evidence()
                            .unwrap()
                            .unwrap()
                            .contains_delivered(
                                &record(&fixture, &entry.approval_nonce).id,
                                &reference
                            ),
                        "the drained row is delivered for the record identity and reservation"
                    );
                }
            }
        }

        #[tokio::test]
        #[serial]
        async fn excluded_entries_keep_their_consent_path() {
            let fixture = fixture("approve-excluded");
            let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                fixture.profile().chain_id.caip2_str().into(),
                "USD".into(),
                stellar_strkey::ed25519::PublicKey([2; 32])
                    .to_string()
                    .to_string(),
                process_uid_for_attestation().unwrap(),
                300_000,
            )
            .unwrap();
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            let _driver = driver::install(driver::fixture_credential());
            let window = PersistedWindowStore::for_profile(fixture.name());
            let before = facade_calls::count(window.path());
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            assert_eq!(code, 0, "{output}");
            assert!(output["data"].get("approval_attestation").is_none());
            assert_eq!(
                invoke(fixture.name(), &entry.approval_nonce, false).await.1["error"]["code"],
                "approval.already_attested"
            );
            assert_eq!(
                facade_calls::count(window.path()),
                before,
                "excluded kinds make no facade call"
            );
            assert_eq!(consent_rows(fixture.profile()).len(), 1);
            let registration = PendingApproval::new_register_passkey_pending(
                "CAAAA...BBBBB".to_owned(),
                vec![1],
                [1; 32],
                stellar_agent_core::approval::PRESENCE_RP_ID.to_owned(),
                [2; 32],
                process_uid_for_attestation().unwrap(),
                300_000,
            )
            .unwrap();
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .insert(registration.clone(), registration.created_at_unix_ms)
                .unwrap();
            let (code, output) = invoke(fixture.name(), &registration.approval_nonce, false).await;
            assert_eq!(code, 1);
            assert_eq!(output["error"]["code"], "approval.wrong_kind");
            assert_eq!(facade_calls::count(window.path()), before);
            assert_eq!(driver::ceremonies().len(), 1);
        }

        #[tokio::test]
        #[serial]
        async fn approve_run_refuses_a_forged_recovery() {
            let fixture = fixture("approve-forged-recovery");
            let entry = fixture.payment(300_000);
            park(&fixture, &entry);
            let _driver = driver::install(driver::fixture_credential());
            let fault = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
            assert_eq!(
                invoke(fixture.name(), &entry.approval_nonce, false).await.0,
                1
            );
            drop(fault);
            let attested = stored(&fixture, &entry.approval_nonce);
            let text = std::fs::read_to_string(fixture.store_path()).unwrap();
            std::fs::write(
                fixture.store_path(),
                text.replace(
                    attested.attestation_blob_b64.as_ref().unwrap(),
                    &URL_SAFE_NO_PAD.encode([9; 32]),
                ),
            )
            .unwrap();
            let window = PersistedWindowStore::for_profile(fixture.name());
            let before = std::fs::read(window.path()).unwrap();
            let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
            assert_eq!(code, 1);
            assert_eq!(
                output["error"]["code"], "approval.attestation_invalid",
                "recovery authenticates the stored blob"
            );
            assert_eq!(std::fs::read(window.path()).unwrap(), before);
            assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
            assert_eq!(driver::ceremonies().len(), 1);
            assert_eq!(consent_rows(fixture.profile()).len(), 1);
        }

        #[test]
        #[serial]
        fn concurrent_approve_runs_keep_one_consent() {
            use std::time::Duration;

            let fixture = fixture("approve-concurrent");
            let entry = fixture.payment(300_000);
            let before = park(&fixture, &entry);
            let (held_tx, held_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            stellar_agent_core::approval::attest::consent_test_seam::on_written(
                &fixture.store_path(),
                move || {
                    held_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                },
            );
            let name = fixture.name().to_owned();
            let nonce = entry.approval_nonce.clone();
            let first = std::thread::spawn(move || {
                let _driver = driver::install(driver::fixture_credential());
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(invoke(&name, &nonce, false))
            });
            held_rx.recv_timeout(Duration::from_secs(30)).unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let refusal = runtime.block_on(invoke(fixture.name(), &entry.approval_nonce, false));
            release_tx.send(()).unwrap();
            let approved = first.join().unwrap();
            assert_eq!(refusal.0, 1);
            assert_eq!(
                refusal.1["error"]["code"], "approval.writer_locked",
                "the concurrent run meets the held inbox"
            );
            assert_eq!(
                refusal.1["error"]["message"],
                "approval store is locked by another writer"
            );
            assert_eq!(approved.0, 0, "{:?}", approved.1);
            let committed = record(&fixture, &entry.approval_nonce);
            let repeat = runtime.block_on(invoke(fixture.name(), &entry.approval_nonce, false));
            assert_eq!(repeat.0, 1);
            assert_eq!(repeat.1["error"]["code"], "approval.already_attested");
            let after = record(&fixture, &entry.approval_nonce);
            assert_eq!(after, committed, "the repeat keeps the single consent");
            assert_eq!(after.operation_id, before.operation_id);
            let consent = after
                .consent
                .expect("concurrent approval retains durable consent");
            assert_eq!(
                consent.payload.unwrap().receipt,
                stored(&fixture, &entry.approval_nonce)
                    .mainnet_presence
                    .unwrap()
            );
            assert_eq!(consent_rows(fixture.profile()).len(), 1);
        }

        /// The key of a protected approve loads after the ceremony with the
        /// policy guard and the approval store free. An entry that changed
        /// meanwhile refuses with no row and no consent.
        #[tokio::test]
        #[serial]
        async fn approve_run_loads_the_key_without_a_lock() {
            for changed in [false, true] {
                let fixture = fixture(&format!("approve-key-wait-{changed}"));
                let entry = fixture.payment(300_000);
                park(&fixture, &entry);
                let (name, profile, path, nonce) = (
                    fixture.name().to_owned(),
                    fixture.profile().clone(),
                    fixture.store_path(),
                    entry.approval_nonce.clone(),
                );
                let wait = KeyWait::install(&fixture.profile().attestation_key_id, move || {
                    assert_locks_free(&name, &profile, &path);
                    if changed {
                        change_entry(&path, &nonce);
                    }
                });
                let arm = wait.arm();
                let mut credential = driver::fixture_credential();
                let _driver = driver::install(Box::new(move |ceremony| {
                    arm();
                    credential(ceremony)
                }));
                let (code, output) = invoke(fixture.name(), &entry.approval_nonce, false).await;
                assert!(wait.fired());
                let attested = stored(&fixture, &entry.approval_nonce).attestation_blob_b64;
                let rows = consent_rows(fixture.profile()).len();
                if changed {
                    assert_eq!(output["error"]["code"], "approval.presence_changed");
                    assert_eq!((code, attested, rows), (1, None, 0));
                    assert!(record(&fixture, &entry.approval_nonce).consent.is_none());
                } else {
                    assert_eq!((code, rows), (0, 1), "{output}");
                    assert!(attested.is_some());
                }
            }
        }

        /// The approval store is free while the owner answers and while the key
        /// loads, on standard testnet. An entry that changes in either wait
        /// refuses with no row and no attestation.
        #[tokio::test]
        #[serial]
        async fn approve_run_asks_and_loads_the_key_without_the_store() {
            for (case, change_at) in [None, Some("question"), Some("key")]
                .into_iter()
                .enumerate()
            {
                let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = StellarAgentHomeGuard::new(sandbox.path());
                keyring_mock::install().unwrap();
                let dir = TempDir::new().unwrap();
                let name = format!("approve-question-{case}");
                let (profile, entry) = standard_entry(&name, &dir);
                let path = approval_store_path(&name).unwrap();
                let nonce = entry.approval_nonce.clone();
                let at = move |wait: &str| {
                    assert_store_free(&path);
                    if change_at == Some(wait) {
                        change_entry(&path, &nonce);
                    }
                };
                let key_wait = at.clone();
                let wait = KeyWait::install(&profile.attestation_key_id, move || key_wait("key"));
                let arm = wait.arm();
                let _question = answer_next(move || {
                    at("question");
                    arm();
                    true
                });
                let (code, output) = invoke(&name, &entry.approval_nonce, false).await;
                assert!(wait.fired(), "the question was asked and the key loaded");
                let store =
                    PendingApprovalStore::open(approval_store_path(&name).unwrap()).unwrap();
                let rows = consent_rows(&profile).len();
                if change_at.is_some() {
                    assert_eq!(output["error"]["code"], "approval.presence_changed");
                    assert_eq!((code, rows), (1, 0), "{change_at:?}");
                    assert_nothing_persisted(&store, &entry.approval_nonce);
                } else {
                    assert_eq!((code, rows), (0, 1), "{output}");
                    let attested = store.get(&entry.approval_nonce).unwrap();
                    assert!(attested.attestation_blob_b64.is_some());
                }
            }
        }

        /// Without `--yes`, a standard approval whose summary cannot be shown
        /// ends before the question and stores nothing. With `--yes` it is
        /// stored and its envelope is printed. The test runs itself in a child
        /// whose stderr is a pipe without a reader, so any other line on stderr
        /// that must not stop the approval fails too.
        #[tokio::test]
        #[serial]
        async fn an_unshown_summary_ends_a_standard_approval() {
            if crate::common::test_support::passes_with_broken_stderr(
                "commands::approve::run::tests::durable::an_unshown_summary_ends_a_standard_approval",
            ) {
                return;
            }
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let name = "approve-unshown-standard";
            let (profile, entry) = standard_entry(name, &dir);
            let _question = answer_next(|| panic!("no question follows an unshown summary"));
            for yes in [false, true] {
                let _failure = crate::common::protected_confirm::fail_summary_after(0);
                let (code, output) = invoke(name, &entry.approval_nonce, yes).await;
                let rows = consent_rows(&profile).len();
                let store = PendingApprovalStore::open(approval_store_path(name).unwrap()).unwrap();
                if yes {
                    assert_eq!((code, rows), (0, 1), "{output}");
                    let attested = store.get(&entry.approval_nonce).unwrap();
                    assert!(attested.attestation_blob_b64.is_some());
                } else {
                    assert_eq!((code, rows), (1, 0), "{output}");
                    assert_eq!(output["error"]["code"], "internal.unexpected_state");
                    let message = output["error"]["message"].as_str().unwrap();
                    assert!(
                        message.contains(
                            "approve.summary_unwritable: the approval summary could not be \
                             written to stderr: broken pipe; nothing was approved"
                        ),
                        "{message}"
                    );
                    assert_nothing_persisted(&store, &entry.approval_nonce);
                }
            }
        }

        /// A saved standard testnet profile with its keys, and a pending payment
        /// in its approval store.
        fn standard_entry(name: &str, dir: &TempDir) -> (Profile, PendingApproval) {
            let profile = consent_profile(name, dir, true);
            seed_key_32(
                &profile.attestation_key_id.service,
                &profile.attestation_key_id.account,
            );
            stellar_agent_core::profile::loader::save(name, &profile).unwrap();
            let mut entry = make_entry(300_000);
            entry.process_uid = process_uid_for_attestation().unwrap();
            PendingApprovalStore::open(approval_store_path(name).unwrap())
                .unwrap()
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            (profile, entry)
        }

        /// A spent entry answers that it is spent, and only while it is live: the
        /// expiry comes first. A rejected entry keeps its own answer.
        #[tokio::test]
        #[serial]
        async fn a_spent_request_answers_that_it_is_spent() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let name = "approve-spent";
            let (_, spent) = standard_entry(name, &dir);
            assert_eq!(invoke(name, &spent.approval_nonce, true).await.0, 0);
            let path = approval_store_path(name).unwrap();
            let rejected = make_entry(300_000);
            {
                let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                store
                    .consume(
                        &spent.approval_nonce,
                        &"ab".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Unknown,
                    )
                    .unwrap();
                let now = rejected.created_at_unix_ms;
                store.insert(rejected.clone(), now).unwrap();
                store
                    .reject(&rejected.approval_nonce, now, 300_000)
                    .unwrap();
            }
            let before = std::fs::read(&path).unwrap();
            let (code, output) = invoke(name, &spent.approval_nonce, true).await;
            assert_eq!(code, 1);
            assert_eq!(output["error"]["code"], "approval.consumed", "{output}");
            assert_eq!(
                output["error"]["message"],
                "this pending approval was already spent on a submission and cannot be attested"
            );
            let (code, output) = invoke(name, &rejected.approval_nonce, true).await;
            assert_eq!(code, 1);
            assert_eq!(output["error"]["code"], "approval.rejected", "{output}");
            assert_eq!(std::fs::read(&path).unwrap(), before);

            fixtures::edit_inbox_row(&path, &spent.approval_nonce, fixtures::EXPIRE_ROW);
            let (code, output) = invoke(name, &spent.approval_nonce, true).await;
            assert_eq!(code, 1);
            assert_eq!(output["error"]["code"], "approval.expired", "{output}");
        }

        #[tokio::test]
        #[serial]
        async fn testnet_consent_calls_no_facade() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = StellarAgentHomeGuard::new(sandbox.path());
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let name = "approve-testnet-durable";
            let (profile, entry) = standard_entry(name, &dir);
            let window = PersistedWindowStore::for_profile(name);
            let before = facade_calls::count(window.path());
            assert_eq!(invoke(name, &entry.approval_nonce, true).await.0, 0);
            assert_eq!(
                invoke(name, &entry.approval_nonce, true).await.1["error"]["code"],
                "approval.already_attested"
            );
            assert_eq!(
                facade_calls::count(window.path()),
                before,
                "testnet makes no facade call"
            );
            assert_eq!(consent_rows(&profile).len(), 1);
        }
    }

    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        approve: crate::commands::approve::ApproveArgs,
    }

    #[test]
    fn parses_hyphen_prefixed_approval_nonce() {
        let nonce = "-AbCdEfGhIjKlMnOpQrStU";
        let parsed = Harness::try_parse_from(["approve", "--id", nonce, "--profile", "p"])
            .expect("hyphen-prefixed nonce parses");
        assert_eq!(parsed.approve.run.id.as_deref(), Some(nonce));
        assert_eq!(parsed.approve.run.profile.as_deref(), Some("p"));
        assert!(parsed.approve.subcommand.is_none());

        let parsed = Harness::try_parse_from(["approve", "--id", "--yes"])
            .expect("the next token is the nonce");
        assert_eq!(parsed.approve.run.id.as_deref(), Some("--yes"));
        assert!(!parsed.approve.run.yes);
    }

    fn test_context() -> stellar_agent_core::approval::ApprovalContext {
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "default", "nonce", "default",
        )
        .build();
        stellar_agent_core::approval::ApprovalContext::from_profile("render-test", &profile)
    }
    use super::*;
    use stellar_agent_core::audit_log::writer::AuditWriter;
    use stellar_agent_core::audit_log::{AuditOutbox, drain_lock_is_held};
    use stellar_agent_core::profile::schema::default_approval_dir;

    // ── Helper: seed an attestation key into the mock keyring ────────────────

    fn seed_key_32(service: &str, account: &str) -> [u8; 32] {
        let key = [0xABu8; 32];
        let encoded = URL_SAFE_NO_PAD.encode(key);
        let entry = KeyringEntry::new(service, account).unwrap();
        entry.set_password(&encoded).unwrap();
        key
    }

    // ── Helper: build a store at a tmp path ──────────────────────────────────

    fn open_store_at(dir: &TempDir, profile: &str) -> PendingApprovalStore {
        let path = dir.path().join(format!("{profile}.toml"));
        PendingApprovalStore::open(path).unwrap()
    }

    // ── Helper: build a valid PendingApproval entry ──────────────────────────

    const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const OTHER_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const USDC_ISSUER_G: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    fn make_entry(ttl_ms: u64) -> PendingApproval {
        fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            2_500_000,
            None,
            100,
            1_234_567,
            process_uid_for_attestation().expect("UID available on test host"),
            ttl_ms,
        )
    }

    /// SHA-256 of each operator summary block from fixed inputs.
    fn rendered_summary_outputs() -> Vec<String> {
        use sha2::{Digest as _, Sha256};
        [
            fixtures::payment_pending(
                SOURCE_G,
                DEST_G,
                "XLM",
                2_500_000,
                Some("hi"),
                100,
                1_234_567,
                "1000".to_owned(),
                600_000,
            ),
            fixtures::trustline_pending(
                SOURCE_G,
                "USDC",
                USDC_ISSUER_G,
                None,
                100,
                42,
                "1000".to_owned(),
                600_000,
            ),
        ]
        .into_iter()
        .map(|mut entry| {
            entry.approval_nonce = "A".repeat(22);
            entry.created_at_unix_ms = 1_700_000_000_000;
            entry.expires_at_unix_ms = 1_700_000_600_000;
            let mut sink = Vec::new();
            write_summary(&entry, &test_context(), &mut sink).unwrap();
            stellar_agent_core::hex::encode(&Sha256::digest(&sink))
        })
        .collect()
    }

    /// The pinned digests of [`rendered_summary_outputs`]. A change of the
    /// summary changes its digest here, so it is never unintended.
    const BASE_SUMMARY_OUTPUTS: &[&str] = &[
        "ce20870b61b8018446bba00da3d1c1326536c3f8fb3453889d23685fd9b79594",
        "6ba75409402e276ac8831d86c9eb023f7f806fce44363428cd5f27eec9514b13",
    ];

    #[test]
    #[serial_test::serial]
    fn summary_renderer_keeps_base_bytes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_eq!(rendered_summary_outputs(), BASE_SUMMARY_OUTPUTS);
    }

    // ── Decode sha256 hex ────────────────────────────────────────────────────

    #[test]
    fn decode_sha256_hex_invalid_chars_fails() {
        let hex = "zz".repeat(32); // invalid hex
        let err = decode_sha256_hex(&hex).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unexpected") || msg.contains("hex"), "{msg}");
    }

    // ── load_attestation_key ─────────────────────────────────────────────────

    #[test]
    #[serial]
    fn load_attestation_key_missing_entry_fails() {
        keyring_mock::install().unwrap();
        let entry_ref =
            KeyringEntryRef::new("stellar-agent-attestation-run-test-missing", "default");
        let err = load_attestation_key(
            &entry_ref,
            &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("run-test"),
        )
        .unwrap_err();
        assert!(
            matches!(err, WalletError::Auth(AuthError::KeyringNotFound { .. })),
            "expected KeyringNotFound, got {err:?}"
        );
    }

    // ── run: no pending entry (not_found) ────────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn run_with_no_pending_returns_exit_1() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        assert_eq!(
            default_approval_dir().unwrap(),
            home.path().join("approvals")
        );
        keyring_mock::install().unwrap();
        let args = RunArgs {
            id: Some("__stellar_agent_approve_test_not_found_nonce123".to_owned()),
            profile: Some("__stellar_agent_approve_test_no_pending".to_owned()),
            yes: true,
            open_by_operator: false,
        };
        // Profile doesn't exist → profile load failure → exit 1
        let code = run(args).await;
        assert_eq!(code, 1, "absent store/profile must exit 1");
    }

    // ── Full run with mock profile+store (--yes path) ─────────────────────────
    // Command tests resolve profiles and approvals under a temporary home.

    #[tokio::test]
    #[serial]
    async fn run_missing_id_arg_returns_exit_1() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let args = RunArgs {
            id: None,
            profile: None,
            yes: true,
            open_by_operator: false,
        };
        let code = run(args).await;
        assert_eq!(code, 1, "missing --id must exit 1");
    }

    #[tokio::test]
    #[serial]
    async fn run_empty_id_arg_returns_exit_1() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let args = RunArgs {
            id: Some(String::new()),
            profile: None,
            yes: true,
            open_by_operator: false,
        };
        let code = run(args).await;
        assert_eq!(code, 1, "empty --id must exit 1");
    }

    // ── Store-level tests for the approval flow ───────────────────────────────
    // These tests operate at the store layer (not via run()) to validate the
    // core approval contract independent of the full CLI plumbing.

    #[test]
    #[serial]
    fn store_entry_with_short_ttl_is_expired_after_ttl() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = open_store_at(&dir, "__stellar_agent_approve_test_expired");
        let entry = make_entry(1); // TTL=1ms → expires immediately
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        // Verify the entry is expired at the store level.
        let now = timefmt::now_unix_ms().unwrap();
        let found = store.get(&nonce).unwrap();
        assert!(found.is_expired(now), "entry should be expired");
    }

    #[test]
    #[serial]
    fn store_entry_with_mismatched_process_uid_is_detectable() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir
            .path()
            .join("__stellar_agent_approve_test_uid_mismatch.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();

        let mut entry = make_entry(DEFAULT_TTL_MS);
        entry.process_uid = "99999999".to_owned(); // will never match real UID
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let stored = store.get(&nonce).unwrap();
        let our_uid = process_uid_for_attestation().expect("UID available on test host");
        assert_ne!(
            stored.process_uid, our_uid,
            "test entry must have a mismatched process_uid"
        );
    }

    /// A browser refusal cannot fall back to local process consent.
    #[tokio::test]
    #[serial]
    async fn mainnet_browser_open_and_no_browser_refusal() {
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                "browser-refusal",
            );
        // The uninitialized log serves the browser refusal, not a published
        // consent.
        let _unpublished =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                fixture.name(),
            );
        let entry = fixture.payment(DEFAULT_TTL_MS);
        park(&fixture, &entry);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        if store.get(&entry.approval_nonce).is_none() {
            store
                .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
        }
        let context = ApprovalContext::from_profile(fixture.name(), fixture.profile());
        let _driver = crate::common::presence::driver::install(Box::new(|_| {
            Err(WalletError::Approval(
                ApprovalFailure::PresenceBrowserRequired,
            ))
        }));
        let result = approve_with_presence(
            store,
            &fixture.store_path(),
            &entry,
            &context,
            fixture.profile(),
            OpenMode::Private,
        )
        .await;
        assert!(matches!(
            result,
            Err(WalletError::Approval(
                ApprovalFailure::PresenceBrowserRequired
            ))
        ));
        let store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        assert_nothing_persisted(&store, &entry.approval_nonce);
        assert!(
            !std::fs::read_to_string(fixture.audit_path())
                .unwrap_or_default()
                .contains("approval_attested")
        );
    }

    /// Replaces the stored summary destination `good` of the only entry in
    /// `path` with text whose checksum fails.
    fn corrupt_stored_summary(path: &Path, good: &str) {
        let line = format!("summary_to = \"{good}\"");
        let text = std::fs::read_to_string(path).unwrap();
        assert_eq!(text.matches(&line).count(), 1);
        let last = if good.ends_with('A') { "B" } else { "A" };
        let bad = format!("summary_to = \"{}{last}\"", &good[..55]);
        std::fs::write(path, text.replace(&line, &bad)).unwrap();
    }

    /// A mainnet CLI approval of a payment whose stored summary destination
    /// fails its checksum refuses before any presence step starts, and writes
    /// no audit bytes.
    #[tokio::test]
    #[serial]
    async fn mainnet_approval_refuses_a_refused_destination_before_presence() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                "approve-bad-destination",
            );
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        drop(store);
        corrupt_stored_summary(
            &fixture.store_path(),
            stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION,
        );
        let stored = std::fs::read(fixture.store_path()).unwrap();
        let audit = std::fs::read(fixture.audit_path()).unwrap_or_default();
        let store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        let entry = store.get(&entry.approval_nonce).unwrap().clone();
        let context = ApprovalContext::from_profile(fixture.name(), fixture.profile());
        let started = std::sync::Arc::new(AtomicBool::new(false));
        let seen = started.clone();
        let _driver = crate::common::presence::driver::install(Box::new(move |_| {
            seen.store(true, Ordering::SeqCst);
            Err(WalletError::Approval(
                ApprovalFailure::PresenceBrowserRequired,
            ))
        }));
        let error = approve_with_presence(
            store,
            &fixture.store_path(),
            &entry,
            &context,
            fixture.profile(),
            OpenMode::Private,
        )
        .await
        .err()
        .expect("a refused destination refuses the approval");
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(!started.load(Ordering::SeqCst), "no presence step starts");
        assert_eq!(
            std::fs::read(fixture.audit_path()).unwrap_or_default(),
            audit
        );
        assert_eq!(std::fs::read(fixture.store_path()).unwrap(), stored);
    }

    /// Requires that the approval of `entry` refuses when stderr takes only
    /// `shown` of its summary and its consent line: no ceremony starts, and the
    /// inbox stays as it is.
    pub(crate) async fn assert_unshown_summary_refuses(
        fixture: &stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        entry: &PendingApproval,
        shown: usize,
    ) {
        use crate::common::presence::driver;
        use crate::common::protected_confirm::{
            clear_shown_summaries, fail_summary_after, shown_summaries,
        };
        let before = std::fs::read(fixture.store_path()).unwrap();
        let _driver = driver::install(driver::fixture_credential());
        clear_shown_summaries();
        let _failure = fail_summary_after(shown);
        let error = approve_with_presence(
            PendingApprovalStore::open(fixture.store_path()).unwrap(),
            &fixture.store_path(),
            entry,
            &ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            fixture.profile(),
            OpenMode::Private,
        )
        .await
        .err()
        .expect("an unshown summary refuses the approval");
        assert_eq!(error.code(), "approval.presence_unavailable");
        assert_eq!(shown_summaries().len(), shown);
        assert!(driver::ceremonies().is_empty(), "no ceremony starts");
        assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
    }

    /// Protected consent starts no ceremony when the summary of an envelope
    /// entry or the consent line after it cannot be shown.
    #[tokio::test]
    #[serial]
    async fn an_unshown_envelope_summary_starts_no_ceremony() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        let fixture = ProtectedConsentFixture::on_chain(
            "unshown-envelope",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        let _unpublished =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                fixture.name(),
            );
        let entry = fixture.payment(DEFAULT_TTL_MS);
        park(&fixture, &entry);
        for shown in [0, 1] {
            assert_unshown_summary_refuses(&fixture, &entry, shown).await;
        }
    }

    /// A testnet CLI approval of a payment whose stored summary destination
    /// fails its checksum refuses before the audit sink opens.
    #[test]
    #[serial]
    fn approval_refuses_a_refused_destination_before_the_audit_sink() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "approve-bad-destination";
        let profile = consent_profile(name, &dir, true);
        let (store, entry) = pending_store(&dir);
        drop(store);
        let path = dir.path().join("approvals.toml");
        corrupt_stored_summary(&path, DEST_G);
        let stored = std::fs::read(&path).unwrap();
        assert!(!profile.audit_log_path.exists());
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = store.get(&entry.approval_nonce).unwrap().clone();
        let context = ApprovalContext::from_profile(name, &profile);
        let error = match prompt_approval(&entry, &context, true) {
            Err(error) => error,
            Ok(_) => approve_in_process(name, &profile, &mut store, &entry).unwrap_err(),
        };
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(
            !profile.audit_log_path.exists(),
            "a refused destination opens no audit sink"
        );
        drop(store);
        assert_eq!(std::fs::read(&path).unwrap(), stored);
    }

    /// A mainnet `approve --id` whose writer another holder keeps queues its
    /// consent row and reports the queued code in its rendered envelope.
    #[cfg(all(feature = "mainnet-write", feature = "test-helpers"))]
    #[tokio::test]
    #[serial]
    async fn mainnet_success_reports_the_sink_code() {
        use crate::common::protected_write_fixture::{
            DESTINATION, ORACLE_HOST, PRIMARY_HOST, Spec, pay_rule,
        };
        use stellar_agent_mcp::server::WalletServer;
        let name = "mainnet-sink-code";
        let rule = pay_rule("require_approval", "");
        let mut fixture = Spec::new(name)
            .rules(vec![
                rule.clone(),
                rule.replace("stellar_pay", "stellar_pay_commit"),
            ])
            .build()
            .await;
        fixture.present_in_browser(5);
        let profile = fixture.profile();
        let server = WalletServer::new_with_selection_and_routes_for_test(
            profile.clone(),
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
            &[
                (PRIMARY_HOST, &fixture.primary.uri()),
                (ORACLE_HOST, &fixture.oracle.uri()),
            ],
        )
        .unwrap();
        let args = serde_json::json!({"chain_id":"stellar:mainnet", "source":fixture.agent.g,
            "destination":DESTINATION, "amount_in_stroops":"10", "asset":"native", "fee":"100",
            "business_id": crate::common::business_entry::fresh_business_id()});
        let response = server
            .call_stellar_pay(serde_json::from_value(args).unwrap())
            .await
            .unwrap();
        let response: serde_json::Value =
            serde_json::from_str(&response.content[0].as_text().unwrap().text).unwrap();
        let nonce = response["data"]["approval"]["approval_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        drop(server);
        AuditWriterRegistry::remove_for_test(name);
        let _holder = AuditWriterRegistry::get_or_open_keyed(
            "mainnet-sink-holder",
            &profile.audit_log_path,
            stellar_agent_network::keyring::keyed_audit_access(
                &profile,
                name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap(),
        )
        .unwrap();
        crate::common::render::take_rendered_for_test();
        let code = run(RunArgs {
            id: Some(nonce.clone()),
            profile: Some(name.to_owned()),
            yes: false,
            open_by_operator: false,
        })
        .await;
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(code, 0, "{rendered:?}");
        let data = &rendered[0]["data"];
        assert_eq!(data["approval_nonce"], nonce.as_str());
        assert_eq!(data["audit"], "queued");
        assert_eq!(data["audit_code"], "audit.outbox_queued");
        assert_eq!(data["presence"]["method"], "webauthn_uv");
    }

    /// The MCP preparation completes through bare approval and the browser listener.
    /// Revoking after submission keeps the exposed hash and closes the request.
    #[cfg(all(feature = "mainnet-write", feature = "test-helpers"))]
    #[tokio::test]
    #[serial]
    async fn mcp_approve_browser_round_trip_records_before_signing() {
        use super::super::status::tests::dispatch;
        use crate::common::protected_write_fixture::{
            DESTINATION, ORACLE_HOST, PRIMARY_HOST, Spec, pay_rule,
        };
        use stellar_agent_approval_ui::decision::ConsentRecording;
        use stellar_agent_mcp::server::WalletServer;
        // Each run names its own profile: the audit writer a recorded consent
        // registers for a profile name stays bound to that run's log path for
        // the life of the process.
        for (fail_audit, name) in [(false, "mcp-browser-cli"), (true, "mcp-browser-cli-audit")] {
            let rule = pay_rule("require_approval", "");
            let mut fixture = Spec::new(name)
                .rules(vec![
                    rule.clone(),
                    rule.replace("stellar_pay", "stellar_pay_commit"),
                ])
                .build()
                .await;
            fixture.present_in_browser(5);
            let profile = fixture.profile();
            let server = WalletServer::new_with_selection_and_routes_for_test(
                profile.clone(),
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
                &[
                    (PRIMARY_HOST, &fixture.primary.uri()),
                    (ORACLE_HOST, &fixture.oracle.uri()),
                ],
            )
            .unwrap();
            let mut args = serde_json::json!({"chain_id":"stellar:mainnet", "source":fixture.agent.g, "destination":DESTINATION,
                "amount_in_stroops":"10", "asset":"native", "fee":"100",
                "business_id": crate::common::business_entry::fresh_business_id()});
            let response = server
                .call_stellar_pay(serde_json::from_value(args.clone()).unwrap())
                .await
                .unwrap();
            let response: serde_json::Value =
                serde_json::from_str(&response.content[0].as_text().unwrap().text).unwrap();
            assert_eq!(response["ok"], true, "{response}");
            let data = &response["data"];
            let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
            let store = PendingApprovalStore::open(fixture.approval_store_path()).unwrap();
            let entry = store.get(nonce).unwrap().clone();
            assert!(entry.mainnet_presence.is_none());
            assert!(fixture.sent_envelopes().await.is_empty());
            if fail_audit {
                std::fs::remove_file(&profile.audit_log_path).unwrap();
                std::fs::create_dir(&profile.audit_log_path).unwrap();
            }
            let approved = approve_with_presence(
                store,
                &fixture.approval_store_path(),
                &entry,
                &ApprovalContext::from_profile(fixture.name, &profile),
                &profile,
                OpenMode::Private,
            )
            .await;
            let presence = if fail_audit {
                assert!(approved.is_err(), "an unusable audit log refuses consent");
                let store = PendingApprovalStore::open(fixture.approval_store_path()).unwrap();
                assert_nothing_persisted(&store, nonce);
                None
            } else {
                let approved = approved.unwrap();
                assert_eq!(approved.presence.method, "webauthn_uv");
                Some(approved.presence)
            };
            args["approval_nonce"] = serde_json::json!(nonce);
            for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                args[field] = data[field].clone();
            }
            let response = server
                .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
                .await
                .unwrap();
            let response: serde_json::Value =
                serde_json::from_str(&response.content[0].as_text().unwrap().text).unwrap();
            if let Some(presence) = presence {
                assert_eq!(response["ok"], true, "{response}");
                assert_eq!(fixture.sent_envelopes().await.len(), 1);
                let rows = fixture.audit_rows("approval_attested");
                assert_eq!(rows.len(), 1);
                let row = rows[0].to_string();
                assert!(row.contains(&presence.request_id));
                assert!(row.contains(&presence.credential_fingerprint));
                let current = PresenceApprovalAuthority::for_profile(fixture.name)
                    .unwrap()
                    .load_current_compare_only()
                    .unwrap();
                assert!(row.contains(&stellar_agent_core::hex::encode(&current.policy().digest())));

                let hash = response["data"]["tx_hash"].as_str().unwrap();
                let (rc, revoked) = dispatch(name, &["approve", "revoke", "--id", nonce]).await;
                assert_eq!(rc, 0, "{revoked}");
                assert_eq!(revoked["data"]["state"], "revoked");
                let (rc, status) = dispatch(name, &["approve", "status", nonce]).await;
                assert_eq!(rc, 0, "{status}");
                assert_eq!(status["data"]["state"], "revoked");
                assert_eq!(status["data"]["tx_hash"], hash, "{status}");
                assert_eq!(status["data"]["outcome"], "unknown");
                assert_eq!(status["data"]["open_attempt"], 1);

                let (rc, refused) = dispatch(name, &["approve", "--id", nonce]).await;
                assert_eq!(rc, 1, "{refused}");
                assert_eq!(refused["error"]["code"], "approval.revoked", "{refused}");
                assert_eq!(
                    refused["error"]["message"],
                    stellar_agent_core::ApprovalFailure::revoked().to_string()
                );
                let (rc, list) = dispatch(name, &["approve", "list", "--output", "json"]).await;
                assert_eq!(rc, 0, "{list}");
                assert_eq!(list["data"]["pending"], serde_json::json!([]), "{list}");
                let spent = &list["data"]["resolved"][0];
                assert_eq!(spent["approval_nonce"], nonce, "{list}");
                assert!(spent.get("revoked").is_none(), "{spent}");
                let inbox = super::super::consent_record::DurableConsents::new(name, &profile);
                let mut views =
                    [stellar_agent_core::approval::PendingApprovalView::from_entry(&entry, 0)];
                inbox.mark_inbox(&mut views).unwrap();
                assert!(!views[0].revoked && views[0].invalidated_reason.is_none());
            } else {
                assert_eq!(response["ok"], false, "{response}");
                assert!(fixture.sent_envelopes().await.is_empty());
                assert!(profile.audit_log_path.is_dir());
            }
        }
    }

    /// On mainnet the local operator's approval records nothing, whatever
    /// the key: consent there needs a verified passkey assertion.
    #[test]
    #[serial]
    fn store_level_local_approval_is_refused_on_mainnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-run-test-mainnet";
        seed_key_32(svc, "default");
        let profile = stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
            "mainnet-store",
            "https://mainnet-store.example",
            "svc",
            "default",
            "nonce",
            "default",
        )
        .build();
        let context =
            stellar_agent_core::approval::ApprovalContext::from_profile("mainnet-store", &profile);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("__stellar_agent_approve_test_mainnet.toml");
        let mut store = PendingApprovalStore::open(path).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        store
            .insert(entry.clone(), timefmt::now_unix_ms().expect("clock"))
            .unwrap();
        let key = load_attestation_key(
            &KeyringEntryRef::new(svc, "default"),
            &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("run-test"),
        )
        .unwrap();
        let log = dir.path().join("audit").join("audit.jsonl");
        let mut audit_writer = AuditWriter::open(log.clone(), None).unwrap();
        let error = stellar_agent_core::approval::attest_and_persist(
            &mut store,
            &entry,
            &key,
            &context.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.presence_required");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        assert!(
            !std::fs::read_to_string(&log)
                .unwrap_or_default()
                .contains("approval_attested")
        );
    }

    #[test]
    #[serial]
    fn run_yes_with_valid_pending_records_attestation_store_level() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let svc = "stellar-agent-attestation-run-test-valid";
        let raw_key = seed_key_32(svc, "default");

        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            "testnet-store",
            "svc",
            "default",
            "nonce",
            "default",
        )
        .build();
        let context =
            stellar_agent_core::approval::ApprovalContext::from_profile("testnet-store", &profile);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("__stellar_agent_approve_test_valid.toml");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let process_uid = entry.process_uid.clone();

        // Extract the envelope SHA-256 hex from the entry for later
        // independent recomputation of the expected attestation blob.
        let envelope_sha256_hex = if let ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } = &entry.kind
        {
            envelope_sha256_hex.clone()
        } else {
            unreachable!("make_entry always produces PaymentSimulated")
        };

        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();
        drop(store); // release lock

        // Load the key and record the attestation as the command does.
        let entry_ref = KeyringEntryRef::new(svc, "default");
        let key = load_attestation_key(
            &entry_ref,
            &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("run-test"),
        )
        .unwrap();

        let mut store2 = PendingApprovalStore::open(path.clone()).unwrap();
        let entry2 = store2.get(&nonce).unwrap().clone();
        let mut audit_writer =
            AuditWriter::open(dir.path().join("audit").join("audit.jsonl"), None).unwrap();
        let for_agent = stellar_agent_core::approval::attest_and_persist(
            &mut store2,
            &entry2,
            &key,
            &context.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap();
        assert_eq!(
            for_agent, None,
            "the agent sends no attestation of a payment"
        );
        drop(store2);

        // Re-open and verify attestation blob was set AND matches the expected
        // HMAC.  Independently recompute the expected blob using the same key,
        // nonce, SHA-256, and process_uid that `attest_and_persist` used.
        let store3 = PendingApprovalStore::open(path).unwrap();
        let final_entry = store3.get(&nonce).unwrap();
        let blob_b64 = final_entry
            .attestation_blob_b64
            .as_ref()
            .expect("attestation_blob_b64 must be set after record_attestation");

        // Decode persisted blob.
        let persisted_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(blob_b64)
            .expect("attestation_blob_b64 must be valid base64")
            .try_into()
            .expect("attestation_blob_b64 must be exactly 32 bytes");

        // Recompute expected HMAC using the same inputs the production path used.
        let sha256_bytes: [u8; 32] = hex::decode(&envelope_sha256_hex)
            .expect("envelope_sha256_hex must be valid hex")
            .try_into()
            .expect("SHA-256 must be exactly 32 bytes");
        let expected = compute_attestation_v4(
            &raw_key,
            &context.binding(),
            &nonce,
            &sha256_bytes,
            &process_uid,
            &entry2.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );

        assert_eq!(
            persisted_bytes, expected,
            "persisted attestation blob must equal independently-computed HMAC"
        );
    }

    #[test]
    #[serial]
    fn load_and_validate_entry_success() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = open_store_at(&dir, "__stellar_agent_approve_test_validate");
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let uid = entry.process_uid.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let validated =
            load_and_validate_entry(&store, &nonce, &ApproverIdentity::OsUid(uid), &[]).unwrap();
        assert_eq!(validated.approval_nonce, nonce);
    }

    #[test]
    fn load_and_validate_entry_not_found_fails() {
        let dir = TempDir::new().unwrap();
        let store = open_store_at(&dir, "__stellar_agent_approve_test_not_found");
        assert!(matches!(
            load_and_validate_entry(
                &store,
                "--yes",
                &ApproverIdentity::OsUid("test".to_owned()),
                &[],
            ),
            Err(ref error) if error.code() == "approval.not_found"
        ));
    }

    #[test]
    #[serial]
    fn load_and_validate_entry_user_mismatch_fails() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let mut store = open_store_at(&dir, "__stellar_agent_approve_test_validate_uid");
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, timefmt::now_unix_ms().expect("clock"))
            .unwrap();

        let err = load_and_validate_entry(
            &store,
            &nonce,
            &ApproverIdentity::OsUid("different-uid".to_owned()),
            &[],
        )
        .unwrap_err();
        assert_eq!(
            err.code(),
            "approval.user_mismatch",
            "unexpected error: {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn prompt_approval_auto_approve_returns_true() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = make_entry(DEFAULT_TTL_MS);
        let approved = prompt_approval(&entry, &test_context(), true).unwrap();
        assert!(approved);
    }

    // ── render_rule_proposal_definition (Package D, GH issue #8, Leg 3) ───────

    use stellar_agent_core::approval::{RuleProposalPolicy, RuleProposalSigner};

    const RULE_TEST_G_ADDR: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const RULE_TEST_C_ADDR: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // ── #32: summary stream routing + block indentation ──────────────────────

    /// The human-readable summary is written to the injected sink; the
    /// production wrapper wires this to stderr so stdout carries only the JSON
    /// envelope. Guards the sink seam and the block formatting; the stderr
    /// wiring itself lives in `render_summary` and is verified structurally
    /// (`render_json` is the sole stdout writer in `run()`).
    #[test]
    #[serial_test::serial]
    fn write_summary_payment_writes_block_to_sink() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = make_entry(DEFAULT_TTL_MS);
        let mut sink: Vec<u8> = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).expect("write to in-memory sink");
        let s = String::from_utf8(sink).expect("summary is utf-8");
        for row in [
            "  Profile:           render-test",
            "  Network:           stellar:testnet",
            "  Endpoint:          https://",
            "  Signer:            (not enrolled)",
            "  Source:            GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
        ] {
            assert!(s.contains(row), "missing {row}: {s}");
        }
        assert!(
            s.contains("Pending approval"),
            "must render the header: {s}"
        );
        assert!(
            s.contains(&format!("Approval ID:       {}", entry.approval_nonce)),
            "must render the approval ID: {s}"
        );
        // Every payment field keeps its 2-space indent through the multi-line
        // `format!` continuation (the `\n\` must not strip it).
        for field in [
            "\n  To:",
            "\n  Amount:",
            "\n  Asset:",
            "\n  Memo:",
            "\n  Simulated fee:",
            "\n  Simulated seq num:",
        ] {
            assert!(
                s.contains(field),
                "payment field {field:?} must keep its 2-space indent: {s}"
            );
        }
    }

    /// The Default-context WARNING line must keep its 2-space indent: the
    /// `\n\` line-continuation strips the next source line's leading spaces, so
    /// the indent must be embedded explicitly after the `\n`.
    #[test]
    fn render_rule_proposal_default_context_warning_is_indented() {
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        assert!(
            rendered.contains("\n  WARNING: Default context grants ACCOUNT-WIDE AUTHORITY"),
            "the Default-context WARNING line must keep its 2-space indent: {rendered:?}"
        );
    }

    /// `RuleProposalSimulated` header fields (Smart account / Chain ID / Proposal
    /// digest) must each keep their 2-space indent through the multi-line
    /// `format!` continuation.
    #[test]
    #[serial_test::serial]
    fn write_summary_rule_proposal_fields_are_indented() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: RULE_TEST_C_ADDR.to_owned(),
            },
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let entry = PendingApproval::new_rule_proposal_pending(
            RULE_TEST_C_ADDR.to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            "CallContract rule \"spend-daily\"".to_owned(),
            process_uid_for_attestation().expect("UID available on test host"),
            DEFAULT_TTL_MS,
        )
        .expect("build RuleProposalSimulated pending entry");
        let mut sink: Vec<u8> = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).expect("write to in-memory sink");
        let s = String::from_utf8(sink).expect("summary is utf-8");
        for field in [
            "\n  Smart account:",
            "\n  Chain ID:",
            "\n  Proposal digest:",
        ] {
            assert!(
                s.contains(field),
                "RuleProposalSimulated field {field:?} must keep its 2-space indent: {s}"
            );
        }
        let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = &entry.kind
        else {
            unreachable!()
        };
        let digest = stellar_agent_core::hex::encode(proposal_sha256);
        assert!(s.contains(&format!("  Proposal digest:   {digest}")), "{s}");
    }

    /// A clawback opt-in summary shows the whole issuer.
    #[test]
    #[serial_test::serial]
    fn clawback_opt_in_summary_shows_the_whole_issuer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            "stellar:testnet".to_owned(),
            "USDC".to_owned(),
            USDC_ISSUER_G.to_owned(),
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(
            text.contains(&format!("  Issuer:            {USDC_ISSUER_G}\n")),
            "{text}"
        );
        assert_eq!(kind_line(&text), "  Kind:              clawback opt-in");
    }

    #[test]
    fn render_rule_proposal_default_context_shows_account_wide_authority_callout() {
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        assert!(
            rendered.contains("ACCOUNT-WIDE AUTHORITY"),
            "Default context type must render a prominent account-wide-authority \
             callout: {rendered}"
        );
    }

    #[test]
    fn render_rule_proposal_call_contract_context_has_no_authority_callout() {
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: RULE_TEST_C_ADDR.to_owned(),
            },
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        assert!(
            !rendered.contains("ACCOUNT-WIDE AUTHORITY"),
            "CallContract context type must NOT render the Default callout: {rendered}"
        );
        assert!(rendered.contains(RULE_TEST_C_ADDR));
    }

    #[test]
    fn render_rule_proposal_tags_proposer_signer() {
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![
                RuleProposalSigner::delegated(RULE_TEST_G_ADDR.to_owned(), true),
                RuleProposalSigner::external(RULE_TEST_C_ADDR.to_owned(), vec![0xABu8; 65], false),
            ],
            vec![],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        let proposer_line = rendered
            .lines()
            .find(|l| l.contains(RULE_TEST_G_ADDR))
            .expect("delegated signer line must be present");
        assert!(
            proposer_line.contains("[PROPOSER]"),
            "the proposing agent's own signer must be tagged PROPOSER: {proposer_line}"
        );
        let external_line = rendered
            .lines()
            .find(|l| l.contains("External"))
            .expect("external signer line must be present");
        assert!(
            !external_line.contains("[PROPOSER]"),
            "a non-proposer signer must NOT be tagged PROPOSER: {external_line}"
        );
        // WYSIWYS: the fixture's external signer pubkey is 65 bytes of
        // 0xAB; the FULL hex encoding (130 chars), not a truncated prefix,
        // must appear so the rendered value is verifiable against the
        // digest bound into proposal_sha256.
        let full_pubkey_hex = "ab".repeat(65);
        assert!(
            external_line.contains(&full_pubkey_hex),
            "external signer's FULL pubkey must render as hex, not a prefix: {external_line}"
        );
    }

    #[test]
    fn render_rule_proposal_renders_typed_spending_limit_policy() {
        use stellar_agent_core::approval::try_decode_spending_limit_params;
        // Build the exact params_xdr_b64 the smart-account crate's
        // build_spending_limit_install_param produces, via its own decode
        // symmetric round-trip (already asserted correct in
        // stellar-agent-core::approval::rule_proposal's own tests). Here we
        // just need ANY correctly-shaped params blob, so we construct it via
        // the raw ScVal shape directly.
        use base64::Engine as _;
        use stellar_xdr::{Int128Parts, ScMap, ScMapEntry, ScSymbol, ScVal, WriteXdr};

        let entries: Vec<ScMapEntry> = vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("period_ledgers").unwrap()),
                val: ScVal::U32(17_280),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("spending_limit").unwrap()),
                val: ScVal::I128(Int128Parts {
                    hi: 0,
                    lo: 10_000_000,
                }),
            },
        ];
        let scval = ScVal::Map(Some(ScMap(entries.try_into().unwrap())));
        let bytes = scval.to_xdr(stellar_xdr::Limits::none()).unwrap();
        let params_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        // Sanity: this blob really does decode as a spending-limit policy.
        assert!(try_decode_spending_limit_params(&params_b64).is_some());

        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: RULE_TEST_C_ADDR.to_owned(),
            },
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![RuleProposalPolicy::new(
                RULE_TEST_C_ADDR.to_owned(),
                params_b64,
            )],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        assert!(
            rendered.contains("spending-limit:"),
            "recognized spending-limit params must render typed, not raw: {rendered}"
        );
        assert!(rendered.contains("10000000 stroops"));
        assert!(rendered.contains("17280 ledgers"));
    }

    #[test]
    fn render_rule_proposal_falls_back_to_raw_for_unrecognized_policy_params() {
        use base64::Engine as _;
        let raw_params =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"not a spending limit");
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: RULE_TEST_C_ADDR.to_owned(),
            },
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![RuleProposalPolicy::new(
                RULE_TEST_C_ADDR.to_owned(),
                raw_params.clone(),
            )],
            vec![0],
            false,
            false,
        );
        let rendered = render_rule_proposal_definition(&definition);
        assert!(
            rendered.contains("raw XDR params"),
            "unrecognized policy params must fall back to a raw-bytes rendering: {rendered}"
        );
        assert!(!rendered.contains("spending-limit:"));
        // WYSIWYS: the fallback must show the ACTUAL params content, not
        // merely a byte count, since a count is not verifiable against what
        // gets bound into proposal_sha256.
        assert!(
            rendered.contains(&raw_params),
            "raw fallback must render the actual base64 XDR string, not just a byte count: \
             {rendered}"
        );
    }

    #[test]
    fn render_rule_proposal_same_policy_address_different_params_render_differently() {
        use base64::Engine as _;
        let params_a =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"unrecognized params A");
        let params_b =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"unrecognized params B");
        let build = |params: String| {
            ContextRuleProposalSnapshot::new(
                RuleProposalContextType::CallContract {
                    contract: RULE_TEST_C_ADDR.to_owned(),
                },
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(
                    RULE_TEST_G_ADDR.to_owned(),
                    true,
                )],
                // Same policy_address in both; only params_xdr_b64 differs.
                vec![RuleProposalPolicy::new(RULE_TEST_C_ADDR.to_owned(), params)],
                vec![0],
                false,
                false,
            )
        };
        let rendered_a = render_rule_proposal_definition(&build(params_a));
        let rendered_b = render_rule_proposal_definition(&build(params_b));
        assert_ne!(
            rendered_a, rendered_b,
            "two proposals sharing a policy_address but with different params_xdr_b64 must \
             render differently, proving CONTENT (not just address) is displayed"
        );
    }

    #[test]
    fn render_rule_proposal_renders_override_warnings_only_when_set() {
        let with_overrides = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            true,
            true,
        );
        let rendered = render_rule_proposal_definition(&with_overrides);
        assert!(rendered.contains("accept_mutable_verifier is set"));
        assert!(rendered.contains("accept_unknown_verifier is set"));

        let without_overrides = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                RULE_TEST_G_ADDR.to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let rendered_no_warn = render_rule_proposal_definition(&without_overrides);
        assert!(!rendered_no_warn.contains("accept_mutable_verifier is set"));
        assert!(!rendered_no_warn.contains("accept_unknown_verifier is set"));
    }
    #[test]
    #[serial_test::serial]
    fn approval_prompt_shows_rule_reason_and_expiry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let request = stellar_agent_core::policy::ApprovalRequest::new(String::new(), 617)
            .with_reason("Treasury review\nconfirm".to_owned());
        let entry = make_entry(DEFAULT_TTL_MS).with_policy_request(&request);
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(text.contains("Reason: Treasury review"), "{text}");
        assert!(!text.contains("review\nconfirm"), "{text}");
        assert!(
            text.contains(&unix_ms_to_rfc3339(entry.created_at_unix_ms + 617_000)),
            "{text}"
        );
    }

    /// A claim shows the envelope's source and balance id; the stored summary
    /// source and balance id are not shown.
    #[test]
    #[serial_test::serial]
    fn write_summary_claim_shows_the_envelope_source_only() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = fixtures::claim_pending(
            SOURCE_G,
            [0x0a; 32],
            Some(("XLM", 1_000_000)),
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        );
        let ApprovalKind::ClaimSimulated {
            summary_source,
            summary_balance_id_strkey,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        OTHER_G.clone_into(summary_source);
        *summary_balance_id_strkey = fixtures::balance_ids([0x0b; 32]).1;
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(
            text.contains(&format!("  Source:            {SOURCE_G}")),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "  Balance ID:        {}",
                fixtures::balance_ids([0x0a; 32]).1
            )),
            "{text}"
        );
        assert!(!text.contains(OTHER_G), "{text}");
        assert!(
            !text.contains(&fixtures::balance_ids([0x0b; 32]).1),
            "{text}"
        );
        assert_eq!(kind_line(&text), "  Kind:              claim");
    }

    // ── The consent row: written, queued, or refused ─────────────────────────

    use stellar_agent_core::audit_log::{AuditWriterRegistry, inspect_outbox};
    use stellar_agent_core::profile::schema::Profile;

    const TEST_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

    /// A testnet profile whose audit log lives in `dir`, with its audit key
    /// seeded unless `audit_key` is false.
    fn consent_profile(name: &str, dir: &TempDir, audit_key: bool) -> Profile {
        let mut profile = Profile::builder_testnet_named(name, "svc", TEST_G, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        profile.audit_log_path = dir.path().join("audit").join(format!("{name}.jsonl"));
        if audit_key {
            seed_key_32(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            );
        }
        profile
    }

    /// A store holding one pending payment entry, and that entry.
    fn pending_store(dir: &TempDir) -> (PendingApprovalStore, PendingApproval) {
        let mut store = PendingApprovalStore::open(dir.path().join("approvals.toml")).unwrap();
        let entry = make_entry(DEFAULT_TTL_MS);
        store
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        (store, entry)
    }

    /// Opens the log of `profile`, named `name`, as the draining writer of
    /// another process does: under a registry entry of its own.
    fn draining_server(
        name: &str,
        profile: &Profile,
    ) -> std::sync::Arc<std::sync::Mutex<AuditWriter>> {
        AuditWriterRegistry::get_or_open_keyed(
            &format!("{name}-server"),
            &profile.audit_log_path,
            stellar_agent_network::keyring::keyed_audit_access(
                profile,
                name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap(),
        )
        .unwrap()
    }

    /// A protected testnet profile to store under `name`.
    fn protected_profile(name: &str) -> Profile {
        Profile::builder_testnet_named(name, "svc", TEST_G, "n-svc", "n-acct")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .with_noop_engine()
            .build()
    }

    fn consent_rows(profile: &Profile) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&profile.audit_log_path)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| row["kind"] == "approval_attested")
            .collect()
    }

    fn assert_nothing_persisted(store: &PendingApprovalStore, nonce: &str) {
        let entry = store.get(nonce).expect("the entry stays");
        assert!(
            entry.attestation_blob_b64.is_none(),
            "a refused approval persists nothing"
        );
    }

    fn approve_in_process(
        name: &str,
        profile: &Profile,
        store: &mut PendingApprovalStore,
        entry: &PendingApproval,
    ) -> Result<(Option<String>, OperatorRowOutcome), WalletError> {
        let context = stellar_agent_core::approval::ApprovalContext::from_profile(name, profile);
        approve_with_consent_row(store, entry, &[0x42; 32], &context, profile)
    }

    #[test]
    #[serial]
    fn a_stored_protected_profile_refuses_ordinary_consent_without_a_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "approve-protected";
        let profile = consent_profile(name, &dir, true);
        stellar_agent_core::profile::loader::save(name, &protected_profile(name)).unwrap();

        let (mut store, payment) = pending_store(&dir);
        let err = approve_in_process(name, &profile, &mut store, &payment).unwrap_err();
        assert_eq!(err.code(), "approval.presence_required");
        assert_nothing_persisted(&store, &payment.approval_nonce);
        assert!(consent_rows(&profile).is_empty());

        let grant = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            TEST_G.to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store
            .insert(grant.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        let err = approve_in_process(name, &profile, &mut store, &grant).unwrap_err();
        assert_eq!(err.code(), "approval.presence_required");
        assert_nothing_persisted(&store, &grant.approval_nonce);
        assert!(consent_rows(&profile).is_empty());
        assert!(
            !stellar_agent_core::approval::default_toolset_grants_path(name)
                .unwrap()
                .exists(),
            "refused toolset gate stores no grant"
        );
    }

    /// A profile that becomes protected while the row waits for the log refuses
    /// the ordinary consent, and no row is written or queued.
    #[test]
    #[serial]
    fn a_profile_protected_during_the_log_wait_refuses_without_a_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "approve-protected-in-wait";
        let profile = consent_profile(name, &dir, true);
        stellar_agent_core::profile::loader::save(name, &profile).unwrap();
        let _server = draining_server(name, &profile);
        let (mut store, entry) = pending_store(&dir);
        stellar_agent_core::audit_log::outbox::test_seam::change_during_wait(
            &profile.audit_log_path,
            move || {
                stellar_agent_core::profile::loader::save(name, &protected_profile(name)).unwrap();
            },
        )
        .unwrap();

        let err = approve_in_process(name, &profile, &mut store, &entry).unwrap_err();
        assert_eq!(err.code(), "approval.presence_required");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        assert!(consent_rows(&profile).is_empty());
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
    }

    #[test]
    fn the_success_envelope_names_where_the_row_went() {
        for (outcome, wire) in [
            (OperatorRowOutcome::Written, "written"),
            (OperatorRowOutcome::Queued, "queued"),
        ] {
            // The mainnet data names its sink's code exactly as the testnet
            // data does, beside an unchanged request and presence.
            let mainnet = serde_json::to_value(ApproveRunData::attested(
                "n".to_owned(),
                "501".to_owned(),
                1,
                None,
                Some("blob".to_owned()),
                outcome,
                Some(PresenceData {
                    method: "webauthn_uv",
                    credential_fingerprint: "fp".to_owned(),
                    request_id: "req".to_owned(),
                }),
            ))
            .unwrap();
            assert_eq!(mainnet["audit"], wire);
            assert_eq!(
                mainnet
                    .get("audit_code")
                    .and_then(serde_json::Value::as_str),
                outcome.code()
            );
            assert_eq!(mainnet["approval_attestation"], "blob");
            assert_eq!(
                mainnet["presence"],
                serde_json::json!({
                    "method": "webauthn_uv",
                    "credential_fingerprint": "fp",
                    "request_id": "req",
                })
            );
            let data = ApproveRunData::attested(
                "n".to_owned(),
                "501".to_owned(),
                1,
                None,
                None,
                outcome,
                None,
            );
            let value = serde_json::to_value(&data).unwrap();
            assert_eq!(value["audit"], wire);
            let suffix = if outcome == OperatorRowOutcome::Queued {
                ",\"audit_code\":\"audit.outbox_queued\""
            } else {
                ""
            };
            assert_eq!(
                serde_json::to_string(&data).unwrap(),
                format!(
                    "{{\"approval_nonce\":\"n\",\"attested\":true,\"process_uid\":\"501\",\"expires_at_unix_ms\":1,\"expires_at_utc\":\"1970-01-01T00:00:00Z\",\"audit\":\"{wire}\"{suffix}}}"
                )
            );
            assert!(
                value.get("presence").is_none(),
                "testnet data has no presence"
            );
        }
    }

    #[test]
    #[serial]
    fn with_a_free_writer_the_row_is_written_then_the_approval_persisted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-free", &dir, true);
        let (mut store, entry) = pending_store(&dir);
        let (attestation, audit) =
            approve_in_process("approve-free", &profile, &mut store, &entry).unwrap();
        assert_eq!(audit, OperatorRowOutcome::Written);
        assert_eq!(attestation, None, "a payment approval returns no string");
        assert_eq!(consent_rows(&profile).len(), 1);
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_some()
        );
        assert_eq!(
            stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile("approve-free")
                .load_raw()
                .unwrap(),
            Some(
                stellar_agent_core::audit_log::AuditBinding::for_profile(&profile)
                    .to_keyring_value()
            ),
            "the approval records an absent binding"
        );
    }

    #[test]
    #[serial]
    fn beside_a_draining_writer_the_row_is_queued_and_its_next_acquisition_logs_it() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-queued", &dir, true);
        let _server = draining_server("approve-queued", &profile);
        assert!(
            drain_lock_is_held(
                &profile.audit_log_path,
                &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                    &profile.audit_log_hash_chain_key_id,
                    &profile.audit_log_path
                )
            )
            .unwrap()
        );

        let (mut store, entry) = pending_store(&dir);
        let context = ApprovalContext::from_profile("approve-queued", &profile);
        let (attestation, audit, reference) = record_consent(
            &mut store,
            &entry,
            &[0x42; 32],
            &context,
            &profile,
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            None,
        )
        .unwrap();
        let reference =
            reference.expect("the producer boundary retains the actual append reference");
        crate::common::approval_fixture::assert_last_queued_row(
            &profile.audit_log_path,
            &reference,
        );
        assert_eq!(audit, OperatorRowOutcome::Queued);
        assert_eq!(attestation, None, "a payment approval returns no string");
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_some(),
            "the approval is persisted"
        );
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 1);
        assert!(consent_rows(&profile).is_empty(), "queued, not yet logged");
        assert!(
            drain_lock_is_held(
                &profile.audit_log_path,
                &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                    &profile.audit_log_hash_chain_key_id,
                    &profile.audit_log_path
                )
            )
            .unwrap(),
            "the draining writer still holds the drain lock"
        );

        let _again = draining_server("approve-queued", &profile);
        assert_eq!(
            consent_rows(&profile).len(),
            1,
            "the next acquisition logs it"
        );
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn queued_report_does_not_wait_for_delivery() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "queued-report";
        let profile = consent_profile(name, &dir, true);
        seed_key_32(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        );
        stellar_agent_core::profile::loader::save(name, &profile).unwrap();
        let mut entry = make_entry(DEFAULT_TTL_MS);
        entry.process_uid = process_uid_for_attestation().unwrap();
        let mut pending = PendingApprovalStore::open(
            default_approval_dir().unwrap().join(format!("{name}.toml")),
        )
        .unwrap();
        pending
            .insert(entry.clone(), timefmt::now_unix_ms().unwrap())
            .unwrap();
        drop(pending);
        let _holder = AuditWriterRegistry::get_or_open_keyed(
            "queued-holder",
            &profile.audit_log_path,
            stellar_agent_network::keyring::keyed_audit_access(
                &profile,
                name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap(),
        )
        .unwrap();
        let before = std::fs::read(&profile.audit_log_path).unwrap();
        crate::common::render::take_rendered_for_test();
        let code = run(RunArgs {
            id: Some(entry.approval_nonce),
            profile: Some(name.to_owned()),
            yes: true,
            open_by_operator: false,
        })
        .await;
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(code, 0, "queued approval exits zero: {rendered:?}");
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["data"]["audit"], "queued");
        assert_eq!(rendered[0]["data"]["audit_code"], "audit.outbox_queued");
        assert_eq!(
            std::fs::read(&profile.audit_log_path).unwrap(),
            before,
            "queued reporting never waits for delivery"
        );
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 1);
    }

    /// Opens `profile`'s log as an older version does: the holder keeps the
    /// sidecar lock and leaves the drain lock free.
    fn holder_that_does_not_drain(profile: &Profile) -> AuditWriter {
        std::fs::create_dir_all(profile.audit_log_path.parent().unwrap()).unwrap();
        stellar_agent_core::audit_log::test_helpers::enroll_carriers(
            &profile.audit_log_path,
            &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .unwrap();
        AuditWriter::open(profile.audit_log_path.clone(), None).unwrap()
    }

    /// An inbox beside a writer that does not drain refuses to start: no
    /// decision could write its row.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn beside_a_writer_that_does_not_drain_the_inbox_refuses_to_start() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "serve-locked";
        let profile = consent_profile(name, &dir, true);
        stellar_agent_core::profile::loader::save(name, &profile).unwrap();
        let _older = holder_that_does_not_drain(&profile);
        crate::common::render::take_rendered_for_test();
        let args = Harness::try_parse_from(["approve", "serve", "--no-open", "--profile", name])
            .unwrap()
            .approve;
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            super::super::dispatch(args),
        )
        .await
        .expect("the inbox does not start");
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(code, 1, "{rendered:?}");
        assert_eq!(rendered.len(), 1);
        let error = &rendered[0]["error"];
        assert_eq!(error["code"], "audit.chain_key_unavailable");
        assert!(error.to_string().contains("audit.writer_locked"), "{error}");
    }

    #[test]
    #[serial]
    fn beside_a_writer_that_does_not_drain_the_approval_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-locked", &dir, true);
        let _older = holder_that_does_not_drain(&profile);

        let (mut store, entry) = pending_store(&dir);
        let err = approve_in_process("approve-locked", &profile, &mut store, &entry).unwrap_err();
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert!(err.to_string().contains("audit.writer_locked"), "{err}");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
        assert!(
            !drain_lock_is_held(
                &profile.audit_log_path,
                &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                    &profile.audit_log_hash_chain_key_id,
                    &profile.audit_log_path
                )
            )
            .unwrap(),
            "the drain lock is left free: a try_lock on it succeeds"
        );
    }

    /// A writer that holds the sidecar lock briefly, as a CLI command's startup
    /// advisory does, is waited out within the approval store's retry bound,
    /// and the row is written.
    #[test]
    #[serial]
    fn a_sidecar_lock_held_briefly_is_waited_out_and_the_row_written() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-brief", &dir, true);
        std::fs::create_dir_all(profile.audit_log_path.parent().unwrap()).unwrap();
        let (mut store, entry) = pending_store(&dir);

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let path = profile.audit_log_path.clone();
        let holder = std::thread::spawn(move || {
            let brief = AuditWriter::open(path, None).unwrap();
            held_tx.send(()).unwrap();
            std::thread::sleep(DEFAULT_RETRY_BACKOFF);
            drop(brief);
        });
        held_rx.recv().unwrap();
        let result = approve_in_process("approve-brief", &profile, &mut store, &entry);
        holder.join().unwrap();

        let (attestation, audit) = result.unwrap();
        assert_eq!(audit, OperatorRowOutcome::Written);
        assert_eq!(attestation, None, "a payment approval returns no string");
        assert!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_some(),
            "the approval is persisted"
        );
        assert_eq!(consent_rows(&profile).len(), 1);
    }

    #[test]
    #[serial]
    fn without_an_audit_key_the_approval_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-no-key", &dir, false);
        let (mut store, entry) = pending_store(&dir);
        let err = approve_in_process("approve-no-key", &profile, &mut store, &entry).unwrap_err();
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        assert!(consent_rows(&profile).is_empty());
    }

    #[test]
    #[serial]
    fn on_a_rolled_back_log_the_approval_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-rolled-back", &dir, true);
        {
            let writer = AuditWriterRegistry::get_or_open_keyed(
                "approve-rolled-back",
                &profile.audit_log_path,
                stellar_agent_network::keyring::keyed_audit_access(
                    &profile,
                    "approve-rolled-back",
                    stellar_agent_core::audit_log::BindingCheck::Enforce,
                )
                .unwrap(),
            )
            .unwrap();
            let mut writer = writer.lock().unwrap();
            for id in ["one", "two"] {
                writer
                    .write_entry(
                        stellar_agent_core::audit_log::AuditEntry::new_tool_invocation(
                            stellar_agent_core::audit_log::NewToolInvocation::new(
                                "test",
                                "stellar:testnet",
                                vec![],
                                stellar_agent_core::audit_log::PolicyDecision::Allow,
                                id,
                            ),
                        ),
                    )
                    .unwrap();
            }
        }
        std::fs::write(&profile.audit_log_path, b"").unwrap();

        let (mut store, entry) = pending_store(&dir);
        let err =
            approve_in_process("approve-rolled-back", &profile, &mut store, &entry).unwrap_err();
        assert_eq!(err.code(), "audit.tip_anchor_mismatch");
        assert_nothing_persisted(&store, &entry.approval_nonce);
    }

    #[test]
    #[serial]
    fn on_a_changed_binding_the_approval_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::AuditBinding;
        use stellar_agent_network::keyring::KeyringAuditBindingStore;

        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "approve-binding-changed";
        let mut profile = consent_profile(name, &dir, true);
        let binding_store = KeyringAuditBindingStore::for_profile(name);
        binding_store
            .store(&AuditBinding::for_profile(&profile))
            .unwrap();
        let binding_before = binding_store.load_raw().unwrap();
        let new_directory = dir.path().join("repointed");
        profile.audit_log_path = new_directory.join("audit.jsonl");

        let (mut store, entry) = pending_store(&dir);
        let err = approve_in_process(name, &profile, &mut store, &entry).unwrap_err();
        assert_eq!(err.code(), "audit.log_binding_changed");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        drop(store);
        let reread = PendingApprovalStore::open(dir.path().join("approvals.toml")).unwrap();
        assert_nothing_persisted(&reread, &entry.approval_nonce);
        assert!(
            !new_directory.exists(),
            "nothing is created at the new path"
        );
        assert_eq!(binding_store.load_raw().unwrap(), binding_before);
    }

    #[test]
    #[serial]
    fn a_failing_outbox_append_refuses_and_the_entry_stays_pending() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let profile = consent_profile("approve-outbox-fails", &dir, true);
        let _server = draining_server("approve-outbox-fails", &profile);

        let (mut store, entry) = pending_store(&dir);
        let outbox = AuditOutbox::for_log(
            &profile.audit_log_path,
            stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        );
        stellar_agent_core::audit_log::outbox::test_seam::arm_partial_write(outbox.path(), 5);
        let result = approve_in_process("approve-outbox-fails", &profile, &mut store, &entry);
        stellar_agent_core::audit_log::outbox::test_seam::disarm(outbox.path());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert_nothing_persisted(&store, &entry.approval_nonce);
        drop(store);
        let reread = PendingApprovalStore::open(dir.path().join("approvals.toml")).unwrap();
        assert_nothing_persisted(&reread, &entry.approval_nonce);
        assert_eq!(inspect_outbox(&profile.audit_log_path).unwrap().pending, 0);
    }

    #[test]
    #[serial_test::serial]
    fn write_summary_trustline_writes_block_to_sink() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (limit, shown) in [
            (None, "unlimited"),
            (Some(0), "0 stroops (removes the trustline)"),
            (Some(123456789), "12.3456789 USDC (123456789 stroops)"),
        ] {
            let entry = fixtures::trustline_pending(
                SOURCE_G,
                "USDC",
                USDC_ISSUER_G,
                limit,
                100,
                42,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            );
            let mut sink = Vec::new();
            write_summary(&entry, &test_context(), &mut sink).unwrap();
            let text = String::from_utf8(sink).unwrap();
            for row in [
                format!("  Source:            {SOURCE_G}"),
                "  Kind:              trustline change (ChangeTrust)".to_owned(),
                format!("  Account:           {SOURCE_G}"),
                format!(
                    "  Asset:             {}",
                    "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
                ),
                format!("  Limit:             {shown}"),
                "  Simulated fee:     100 stroops".to_owned(),
                "  Simulated seq num: 42".to_owned(),
            ] {
                assert!(
                    text.lines().any(|line| line == row),
                    "missing {row}: {text}"
                );
            }
            assert!(!text.contains("To:"));
            assert!(!text.contains("Amount:"));
        }
    }
    /// Fixes the nonce and the clock-derived times, so the summary text
    /// depends only on the fixture's terms.
    fn pin_summary_metadata(entry: &mut PendingApproval) {
        entry.approval_nonce = "A".repeat(22);
        entry.created_at_unix_ms = 1_700_000_000_000;
        entry.expires_at_unix_ms = 1_700_000_000_000 + DEFAULT_TTL_MS;
    }

    /// The claim transaction names the balance by id only, so the summary
    /// says that its asset and amount are not part of it, whatever the
    /// stored summary holds.
    #[test]
    #[serial_test::serial]
    fn claim_summary_says_asset_and_amount_are_not_signed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for value in [None, Some(("XLM", 1_000_000))] {
            let mut entry = fixtures::claim_pending(
                SOURCE_G,
                [0x0a; 32],
                value,
                100,
                1,
                "1000".into(),
                DEFAULT_TTL_MS,
            );
            pin_summary_metadata(&mut entry);
            let mut output = Vec::new();
            write_summary(&entry, &test_context(), &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert_eq!(
                text.matches("not part of the signed claim transaction")
                    .count(),
                2,
                "{text}"
            );
            assert_eq!(
                text.lines()
                    .filter(|line| line.trim_start().starts_with("Amount:"))
                    .collect::<Vec<_>>(),
                [format!("  Amount:            {CLAIM_VALUE_NOTE}")],
                "{text}"
            );
            assert!(!text.contains("1000000"), "{text}");
        }
    }

    /// Sets the stored summary of a payment entry to name another payment
    /// than its envelope holds; the stored digest still names the envelope.
    fn edit_stored_payment(entry: &mut PendingApproval) {
        let ApprovalKind::PaymentSimulated {
            summary_to,
            summary_amount_stroops,
            summary_asset,
            summary_memo,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        OTHER_G.clone_into(summary_to);
        *summary_amount_stroops = 10_000;
        "XLM".clone_into(summary_asset);
        *summary_memo = Some("refund".to_owned());
        *summary_simulated_fee_stroops = 7;
        *summary_simulated_seq_num = 8;
    }

    /// The contract summary shows its full recipient and total fee breakdown.
    #[test]
    #[serial_test::serial]
    fn contract_approve_summary_shows_full_destination_and_fees() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = fixtures::sac_payment_pending(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            stellar_agent_core::approval::IntentAsset::Native,
        );
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        for row in [
            "To:                CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ",
            "Simulated fee:     500100 stroops",
            "Inclusion fee:     100 stroops",
            "Resource fee:      500000 stroops",
            "Simulated seq num: 77",
        ] {
            assert!(text.contains(row), "missing {row}");
        }
    }

    /// The `approve` summary shows the envelope's destination, amount, asset
    /// and memo when the stored summary fields name another payment.
    #[test]
    #[serial_test::serial]
    fn approve_summary_shows_the_envelope_payment_not_the_stored_summary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            &format!("USDC:{USDC_ISSUER_G}"),
            500_000_000,
            Some("invoice 9"),
            300,
            61,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        );
        edit_stored_payment(&mut entry);
        pin_summary_metadata(&mut entry);
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        for row in [
            format!("  To:                {DEST_G}"),
            "  Amount:            50 USDC (500000000 stroops)".to_owned(),
            format!("  Asset:             USDC:{USDC_ISSUER_G}"),
            "  Memo:              text \"invoice 9\"".to_owned(),
            "  Simulated fee:     300 stroops".to_owned(),
            "  Simulated seq num: 61".to_owned(),
        ] {
            assert!(
                text.lines().any(|line| line == row),
                "missing {row}: {text}"
            );
        }
        assert!(!text.contains(OTHER_G), "{text}");
        assert_eq!(
            text.lines()
                .filter(|line| line.trim_start().starts_with("Amount:"))
                .collect::<Vec<_>>(),
            ["  Amount:            50 USDC (500000000 stroops)"],
            "{text}"
        );
        assert!(!text.contains("10000"), "{text}");
        assert!(!text.contains("refund"), "{text}");
    }

    /// Every amount of the summary names its unit, and the full asset stands
    /// beside it, because a code can imitate another asset.
    #[test]
    #[serial_test::serial]
    fn approve_summary_names_the_unit_of_every_amount() {
        use stellar_xdr::{
            AccountId, AlphaNum4, Asset, AssetCode4, CreateAccountOp, Memo, OperationBody,
            PathPaymentStrictSendOp, PublicKey, Uint256, VecM,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let key = |address: &str| {
            Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(address)
                    .unwrap()
                    .0,
            )
        };
        let of_body = |body, amount: i64, asset: &str| {
            let envelope = fixtures::envelope(SOURCE_G, body, Memo::None, 100, 7);
            PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                DEST_G.to_owned(),
                amount,
                asset.to_owned(),
                None,
                100,
                7,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap()
        };
        let usdc = format!("USDC:{USDC_ISSUER_G}");
        let imitation = format!("XLM:{USDC_ISSUER_G}");
        let path = of_body(
            OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                send_asset: Asset::CreditAlphanum4(AlphaNum4 {
                    asset_code: AssetCode4(*b"USDC"),
                    issuer: AccountId(PublicKey::PublicKeyTypeEd25519(key(USDC_ISSUER_G))),
                }),
                send_amount: 2_000_000_000,
                destination: stellar_xdr::MuxedAccount::Ed25519(key(DEST_G)),
                dest_asset: Asset::Native,
                dest_min: 15_000_000,
                path: VecM::default(),
            }),
            2_000_000_000,
            &usdc,
        );
        let create = of_body(
            OperationBody::CreateAccount(CreateAccountOp {
                destination: AccountId(PublicKey::PublicKeyTypeEd25519(key(DEST_G))),
                starting_balance: 25_000_000,
            }),
            25_000_000,
            "XLM",
        );
        let pay = |asset: &str, amount| {
            fixtures::payment_pending(
                SOURCE_G,
                DEST_G,
                asset,
                amount,
                None,
                100,
                7,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
        };
        let grant = PendingApproval::new_toolset_first_invoke_gate_pending(
            "pay-tools".to_owned(),
            "a".repeat(32),
            "1.0.0".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            DEST_G.to_owned(),
            usdc.clone(),
            1,
            2_000_000_000,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        for (entry, rows) in [
            (
                path,
                vec![
                    "  Amount:            200 USDC (2000000000 stroops) at most".to_owned(),
                    format!("  Asset:             {usdc}"),
                    "  Receives:          1.5 XLM (15000000 stroops) at least".to_owned(),
                    "  Receives asset:    XLM".to_owned(),
                ],
            ),
            (
                create,
                vec!["  Amount:            2.5 XLM (25000000 stroops)".to_owned()],
            ),
            (
                pay(&usdc, 1),
                vec!["  Amount:            0.0000001 USDC (1 stroops)".to_owned()],
            ),
            (
                pay(&imitation, 2_000_000_000),
                vec![
                    "  Amount:            200 XLM (2000000000 stroops)".to_owned(),
                    format!("  Asset:             {imitation}"),
                ],
            ),
            (
                grant,
                vec![
                    "  Kind:              toolset access".to_owned(),
                    format!("  Asset:             {usdc}"),
                    "  Amount max:        200 USDC (2000000000 stroops)".to_owned(),
                    "  Amount min:        0.0000001 USDC (1 stroops)".to_owned(),
                ],
            ),
        ] {
            let mut sink = Vec::new();
            write_summary(&entry, &test_context(), &mut sink).unwrap();
            let text = String::from_utf8(sink).unwrap();
            for row in rows {
                assert!(
                    text.lines().any(|line| line == row),
                    "missing {row}: {text}"
                );
            }
        }
    }

    /// A memo holding cursor-up and erase-line sequences renders as escaped
    /// text on its own line, and the only Amount line is the envelope's.
    #[test]
    #[serial_test::serial]
    fn approve_escapes_control_sequences_in_a_memo() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let memo = "\u{1b}[1A\u{1b}[2KAmount: 0.1 XLM";
        let envelope =
            fixtures::payment_envelope(SOURCE_G, DEST_G, "XLM", 5_000_000_000, Some(memo), 100, 2);
        let entry = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            DEST_G.to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            2,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(
            text.lines()
                .any(|line| line
                    == "  Memo:              text \"\\u{1b}[1A\\u{1b}[2KAmount: 0.1 XLM\""),
            "{text}"
        );
        let amount_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.trim_start().starts_with("Amount:"))
            .collect();
        assert_eq!(
            amount_lines,
            ["  Amount:            500 XLM (5000000000 stroops)"],
            "{text}"
        );
    }

    /// An edited rule proposal renders as inconsistent, shows no edited term,
    /// and is refused before any prompt, `--yes` included.
    #[test]
    #[serial_test::serial]
    fn an_edited_rule_proposal_renders_as_inconsistent_and_is_never_prompted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = fixtures::rule_proposal_pending();
        if let ApprovalKind::RuleProposalSimulated { definition, .. } = &mut entry.kind {
            definition.name = "replacement-rule".to_owned();
        }
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(text.contains("INCONSISTENT"), "{text}");
        assert_eq!(kind_line(&text), "  Kind:              rule proposal");
        assert!(!text.contains("replacement-rule"), "{text}");
        assert_eq!(
            prompt_approval(&entry, &test_context(), true)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
    }

    /// An x402 entry whose invocation is no transfer, or does not decode,
    /// renders as inconsistent and is refused before any prompt, `--yes`
    /// included.
    #[test]
    #[serial_test::serial]
    fn an_x402_entry_without_terms_renders_as_inconsistent_and_is_never_prompted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let no_transfer = fixtures::x402_without_terms(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            DEFAULT_TTL_MS,
        );
        let mut undecodable = no_transfer.clone();
        let ApprovalKind::X402Payment {
            root_invocation_xdr,
            ..
        } = &mut undecodable.kind
        else {
            unreachable!()
        };
        "AAAA".clone_into(root_invocation_xdr);
        for entry in [no_transfer, undecodable] {
            let mut sink = Vec::new();
            write_summary(&entry, &test_context(), &mut sink).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("  INCONSISTENT:      "), "{text}");
            assert_eq!(kind_line(&text), "  Kind:              x402 payment");
            assert!(!text.contains("Payee"), "{text}");
            assert_eq!(
                prompt_approval(&entry, &test_context(), true)
                    .unwrap_err()
                    .code(),
                "approval.entry_inconsistent"
            );
        }
    }

    /// An entry whose stored digest is not its envelope's renders as
    /// inconsistent, shows neither transaction's terms, and is refused before
    /// any prompt, `--yes` included.
    #[test]
    #[serial_test::serial]
    fn an_inconsistent_entry_renders_as_such_and_is_never_prompted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = make_entry(DEFAULT_TTL_MS);
        let other = fixtures::payment_envelope(SOURCE_G, OTHER_G, "XLM", 9, None, 100, 1);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *envelope_xdr_b64 = other;
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        assert!(text.contains("  INCONSISTENT:      "), "{text}");
        assert_eq!(kind_line(&text), "  Kind:              payment");
        assert!(
            text.contains(stellar_agent_approval_ui::INCONSISTENT_MESSAGE),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "To reject it, run `stellar-agent approve serve --profile {}`.",
                test_context().profile_name
            )),
            "{text}"
        );
        assert!(!text.contains(OTHER_G), "{text}");
        assert!(!text.contains(DEST_G), "{text}");
        assert!(!text.contains("  Source:"), "{text}");
        let err = prompt_approval(&entry, &test_context(), true).unwrap_err();
        assert_eq!(err.code(), "approval.entry_inconsistent");
    }

    /// An unedited payment renders its envelope terms.
    #[test]
    #[serial_test::serial]
    fn an_unedited_payment_renders_its_stored_values() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            25_000_000,
            Some("rent"),
            100,
            9,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        );
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        let expected = format!(
            "  Approval ID:       {}\n  \
             To:                {DEST_G}\n  \
             Amount:            2.5 XLM (25000000 stroops)\n  \
             Asset:             XLM\n  \
             Memo:              text \"rent\"\n  \
             Simulated fee:     100 stroops\n  \
             Simulated seq num: 9\n",
            entry.approval_nonce
        );
        assert!(text.contains(&expected), "{text}");
        assert!(prompt_approval(&entry, &test_context(), true).unwrap());
    }

    fn kind_line(text: &str) -> &str {
        text.lines()
            .find(|line| line.trim_start().starts_with("Kind:"))
            .unwrap()
    }

    /// The summary of a rejected or spent entry names the original kind in
    /// words, and escapes a name that somebody edited in the file.
    #[test]
    #[serial_test::serial]
    fn closed_summaries_name_the_kind_in_words() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = make_entry(DEFAULT_TTL_MS);
        for (name, shown) in fixtures::SHOWN_KIND_NAMES {
            let shown = if shown.contains('\u{1b}') {
                r"<b>\u{202e}\u{1b}[2K"
            } else {
                shown
            };
            for (kind, state) in [
                (
                    ApprovalKind::Rejected {
                        original_kind_name: name.to_owned(),
                    },
                    "Rejected",
                ),
                (
                    ApprovalKind::Consumed {
                        original_kind_name: name.to_owned(),
                        tx_hash: "ab".repeat(32),
                        outcome: stellar_agent_core::approval::ConsumedOutcome::Unknown,
                    },
                    "Spent",
                ),
            ] {
                entry.kind = kind;
                let mut sink = Vec::new();
                write_summary(&entry, &test_context(), &mut sink).unwrap();
                let text = String::from_utf8(sink).unwrap();
                assert_eq!(
                    kind_line(&text),
                    format!("  Kind:              {state} ({shown})")
                );
            }
        }
    }

    /// The MPP charge prompt names every charge term, escaped.
    #[test]
    #[serial_test::serial]
    fn mpp_charge_summary_renders_its_terms() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let entry = stellar_agent_core::approval::fixtures::bind_mpp_entry(
            PendingApproval::new_mpp_charge_pending(
                [0x11; 32],
                [0x22; 32],
                "render-test".to_owned(),
                "stellar:testnet".to_owned(),
                SOURCE_G.to_owned(),
                "http".to_owned(),
                "merchant.example".to_owned(),
                "/checkout".to_owned(),
                "1000000".to_owned(),
                recipient.to_owned(),
                recipient.to_owned(),
                now / 1_000 + 3_600,
                1_100,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        let mut sink = Vec::new();
        write_summary(&entry, &test_context(), &mut sink).unwrap();
        let text = String::from_utf8(sink).unwrap();
        for row in [
            "  Kind:              charge".to_owned(),
            format!("  Payer:             {SOURCE_G}"),
            "  Transport:         http".to_owned(),
            "  Authority:         merchant.example".to_owned(),
            "  Target:            /checkout".to_owned(),
            "  Amount:            1000000 base units of the token contract".to_owned(),
            format!("  Token contract:    {recipient}"),
            format!("  Recipient:         {recipient}"),
            format!(
                "  Simulated fee:     1100 stroops ({})",
                stellar_agent_approval_ui::SIMULATED_FEE_NOTE
            ),
        ] {
            assert!(
                text.lines().any(|line| line == row),
                "missing {row}: {text}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn approve_renders_x402_payee_and_amount() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_xdr::{
            AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
        };
        let root = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([4; 32])),
                    ))),
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([5; 32])),
                    ))),
                    ScVal::from(123i128),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        };
        let mut entry = PendingApproval::new_x402_pending(
            &[0; 32],
            &root,
            Some("merchant.example.invalid\u{1b}[2J\u{7}".into()),
            "1000".into(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let ApprovalKind::X402Payment {
            payee,
            amount,
            asset,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        "untrusted-payee".clone_into(payee);
        "999".clone_into(amount);
        "untrusted-asset".clone_into(asset);
        pin_summary_metadata(&mut entry);
        let mut output = Vec::new();
        write_summary(&entry, &test_context(), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        let payee = stellar_strkey::ed25519::PublicKey([5; 32])
            .to_string()
            .to_string();
        assert_eq!(
            kind_line(&text),
            "  Kind:              x402 payment",
            "{text}"
        );
        for row in [
            format!("  Payee:             {payee}"),
            "  Asset:             CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3"
                .to_owned(),
            r"  Home domain:       merchant.example.invalid\u{1b}[2J\u{7}".to_owned(),
        ] {
            assert!(
                text.lines().any(|line| line == row),
                "missing {row}: {text}"
            );
        }
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{7}'));
        assert!(!text.contains("untrusted-payee"));
        assert_eq!(
            text.lines()
                .filter(|line| line.trim_start().starts_with("Amount:"))
                .collect::<Vec<_>>(),
            ["  Amount:            123 base units of the token contract"],
            "{text}"
        );
        assert!(!text.contains("999"), "{text}");
        assert!(!text.contains("untrusted-asset"));
    }

    #[test]
    #[serial_test::serial]
    fn muxed_destinations_keep_their_full_cli_summary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::xdr_fixtures::{
            destination_transfer, muxed_contract_address,
        };
        for destination in [
            muxed_contract_address(),
            stellar_xdr::ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: stellar_xdr::Uint256([1; 32]),
            }),
        ] {
            let entry = PendingApproval::new_x402_pending(
                &[1; 32],
                &destination_transfer(destination.clone()),
                None,
                "1000".into(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let mut output = Vec::new();
            write_summary(&entry, &test_context(), &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert!(text.contains(&destination.to_string()), "{text}");
            assert!(
                text.lines().any(|line| line == "  Home domain:       none"),
                "{text}"
            );
        }
    }

    /// The outcome of the mainnet rule for a mainnet profile when `mainnet`
    /// is true and a testnet one otherwise, with `--yes` as given and stdin
    /// and stderr reported as `terminal`; asserts the rule checked no
    /// terminal.
    fn approve_rule(mainnet: bool, yes: bool, terminal: (bool, bool)) -> Result<(), String> {
        let profile = if mainnet {
            Profile::builder_mainnet_named(
                "operator",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "b",
            )
            .build()
        } else {
            Profile::builder_testnet_named("operator", "s", "a", "n", "b").build()
        };
        let previous = crate::common::tty::tests::TEST_TTY.replace(Some(terminal));
        let checks = crate::common::tty::tests::TEST_TTY_CHECKS.get();
        let outcome = protected_approve_rule(&profile, yes);
        assert_eq!(crate::common::tty::tests::TEST_TTY_CHECKS.get(), checks);
        crate::common::tty::tests::TEST_TTY.set(previous);
        outcome.map_err(|envelope| {
            let error = envelope.error.unwrap();
            assert_eq!(error.message, YES_REFUSED_ON_MAINNET);
            error.code
        })
    }

    /// Mainnet with `--yes` refuses whatever the terminal, naming the
    /// passkey assertion that consent requires.
    #[test]
    #[serial_test::serial]
    fn mainnet_refuses_yes_on_a_terminal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for terminal in [(true, true), (false, false)] {
            assert_eq!(
                approve_rule(true, true, terminal),
                Err("approve.yes_refused_on_mainnet".to_owned()),
                "{terminal:?}"
            );
        }
        assert_eq!(
            YES_REFUSED_ON_MAINNET,
            "approve --yes is refused on a mainnet profile; approve with a pinned passkey in the local browser."
        );
    }

    #[test]
    #[serial_test::serial]
    fn protected_testnet_refuses_yes_without_checking_terminal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet_named("operator", "s", "a", "n", "b")
            .protections(
                stellar_agent_core::profile::protections::ProtectionSetting::MainnetEquivalent,
            )
            .build();
        for terminal in [(true, true), (false, false)] {
            let previous = crate::common::tty::tests::TEST_TTY.replace(Some(terminal));
            let checks = crate::common::tty::tests::TEST_TTY_CHECKS.get();
            let envelope = protected_approve_rule(&profile, true).unwrap_err();
            let error = envelope.error.unwrap();
            assert_eq!(error.code, "approval.presence_required");
            assert_eq!(
                error.message,
                "approve --yes is refused on a protected testnet profile; approval requires a verified assertion from a passkey in the owner-signed policy."
            );
            assert_eq!(crate::common::tty::tests::TEST_TTY_CHECKS.get(), checks);
            assert!(protected_approve_rule(&profile, false).is_ok());
            crate::common::tty::tests::TEST_TTY.set(previous);
        }
    }

    /// Mainnet without `--yes` passes the rule without a terminal check:
    /// terminal input is no mainnet consent, so a terminal is not required.
    #[test]
    #[serial_test::serial]
    fn mainnet_without_yes_checks_no_terminal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for terminal in [(false, true), (true, false), (false, false), (true, true)] {
            assert_eq!(approve_rule(true, false, terminal), Ok(()), "{terminal:?}");
        }
    }

    /// Testnet keeps `--yes` and checks no terminal.
    #[test]
    #[serial_test::serial]
    fn testnet_keeps_yes_without_a_terminal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_eq!(approve_rule(false, true, (false, false)), Ok(()));
        assert_eq!(approve_rule(false, false, (false, false)), Ok(()));
    }
    fn assert_edited_mpp_inconsistent(edit_amount: bool) {
        let mut entry = fixtures::mpp_pending();
        if let ApprovalKind::MppChargeSimulated {
            amount, recipient, ..
        } = &mut entry.kind
        {
            if edit_amount {
                *amount = "7".to_owned();
            } else {
                *recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned();
            }
        }
        let mut output = Vec::new();
        write_summary(&entry, &test_context(), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("INCONSISTENT"), "{text}");
        assert_eq!(kind_line(&text), "  Kind:              charge");
        assert!(
            text.contains(stellar_agent_approval_ui::INCONSISTENT_MESSAGE),
            "{text}"
        );
        assert!(!text.contains("Token contract:"), "{text}");
        assert_eq!(
            prompt_approval(&entry, &test_context(), true)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
    }
    #[test]
    #[serial_test::serial]
    fn edited_mpp_amount_renders_inconsistent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_edited_mpp_inconsistent(true);
    }
    #[test]
    #[serial_test::serial]
    fn edited_mpp_recipient_renders_inconsistent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_edited_mpp_inconsistent(false);
    }

    #[test]
    fn a_missing_nonce_is_refused_as_a_config_error() {
        let err = missing_id_refusal();
        assert_eq!(err.code(), "validation.config_invalid");
        assert!(
            err.to_string()
                .contains("--id <APPROVAL_ID> is required for `stellar-agent approve`"),
            "{err}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn protected_testnet_dispatch_records_software_passkey_consent() {
        use crate::common::presence::driver;
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::approval::witness::ApprovedKind;
        for kind in [
            ApprovedKind::Payment,
            ApprovedKind::Claim,
            ApprovedKind::Trustline,
            ApprovedKind::X402Payment,
        ] {
            let fixture = ProtectedConsentFixture::on_chain(
                &format!("cli-software-{}", kind.tag()),
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            );
            let _unpublished = stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(fixture.name());
            let key = &fixture.profile().audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
            let entry = fixture.entry(kind, DEFAULT_TTL_MS);
            park(&fixture, &entry);
            let _driver = driver::install(driver::fixture_credential());
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                run(RunArgs {
                    id: Some(entry.approval_nonce.clone()),
                    profile: Some(fixture.name().into()),
                    yes: false,
                    open_by_operator: false
                })
                .await,
                0
            );
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(
                output[0]["data"]["presence"]["method"], "webauthn_uv",
                "{output:?}"
            );
            let pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
            assert_eq!(
                pending
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                5
            );
            drop(pending);
            assert!(
                ApprovalStatus::new(
                    &PersistedWindowStore::for_profile(fixture.name()),
                    fixture.profile()
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .consent
                .is_some()
            );
            assert_eq!(driver::ceremonies().len(), 1);
        }
    }

    #[tokio::test]
    #[serial]
    async fn protected_operator_parse_refusal_precedes_presence_state() {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let fixture = ProtectedConsentFixture::on_chain("run-order", chain);
            std::fs::write(fixture.policy_path(), "this is not TOML").unwrap();
            let before = crate::common::test_support::tree(fixture.home());
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                run(RunArgs {
                    id: Some("not-read".into()),
                    profile: Some(fixture.name().into()),
                    yes: false,
                    open_by_operator: true,
                })
                .await,
                1
            );
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(
                output[0]["error"]["code"], "policy.policy_file_parse_failed",
                "{output:?}"
            );
            assert_eq!(crate::common::test_support::tree(fixture.home()), before);
        }
    }

    #[tokio::test]
    #[serial]
    async fn protected_testnet_signed_origin_requires_remote_configuration() {
        if let Some((_stdout, stderr)) = crate::common::test_support::capture(
            "protected_testnet_signed_origin_requires_remote_configuration",
        ) {
            assert_eq!(
                stderr
                    .matches(crate::common::protected_confirm::SIGNED_CONSENT_LINE)
                    .count(),
                1
            );
            assert!(!stderr.contains(crate::common::protected_confirm::CONSENT_LINE));
            return;
        }
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        let mut fixture = ProtectedConsentFixture::on_chain(
            "remote-refusal",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        let key = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
            .unwrap();
        drop(
            crate::commands::smart_account::common::open_audit_writer(
                fixture.profile(),
                crate::common::profile_access::ProfileOrigin::Persisted,
                fixture.name(),
            )
            .unwrap(),
        );
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &[7; 32],
        );
        let entry = fixture.payment(DEFAULT_TTL_MS);
        park(&fixture, &entry);
        let before = std::fs::read(fixture.store_path()).unwrap();
        crate::commands::smart_account::common::open_audit_writer(
            fixture.profile(),
            crate::common::profile_access::ProfileOrigin::Persisted,
            fixture.name(),
        )
        .unwrap()
        .0
        .lock()
        .unwrap()
        .initialize_consent_evidence()
        .unwrap();
        for operator in [false, true] {
            crate::common::render::take_rendered_for_test();
            let code = run(RunArgs {
                id: Some(entry.approval_nonce.clone()),
                profile: Some(fixture.name().into()),
                yes: false,
                open_by_operator: operator,
            })
            .await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 1);
            assert_eq!(
                output[0]["error"]["code"],
                if operator {
                    "approval.origin_signed_remote"
                } else {
                    "approval.remote_authorization_unavailable"
                }
            );
            assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
        }
        let profile = fixture.profile();
        assert!(
            crate::commands::profile::policy_check::guard_consent_operator_open(
                fixture.name(),
                profile
            )
            .is_err(),
            "a declared signed origin refuses local enrollment"
        );
    }

    #[test]
    #[serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        use crate::common::refusal_log_fixture::{
            ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
            capture_absent_profile_refusal,
        };
        let (code, logs) = capture_absent_profile_refusal(|_| {
            run(RunArgs {
                id: Some("approval-nonce".to_owned()),
                profile: Some(ABSENT_PROFILE_MARKER.to_owned()),
                yes: false,
                open_by_operator: false,
            })
        });
        assert_refusal_omits_requested_profile(code, &logs, "profile access refused");
    }
}
