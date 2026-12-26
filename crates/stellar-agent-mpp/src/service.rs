//! Shared durable orchestration used by the CLI and MCP host boundaries.

use std::{fmt, path::PathBuf, sync::Mutex};

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use stellar_agent_core::{
    approval::{
        ApprovalError, AttestationBinding, ConsumedOutcome, DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
        mpp::approval_subject,
        open_with_retry,
        store::{PendingApproval, PendingApprovalStore},
    },
    audit_log::{AuditEntry, BindingCheck, PolicyDecision, ValueLegRecord},
    envelope::Envelope,
    error::WalletError,
    observability::RedactedStrkey,
    policy::{
        PolicyEngine, ToolDescriptor,
        v1::{ValueClass, ValueEffects},
    },
    profile::{
        protections::refuse_unsupported_write,
        schema::{Profile, StateDirError},
    },
};
use stellar_agent_network::{audit_acquisition, signing::Signer};

use crate::{
    AuthorizationRecord, AuthorizationStatus, MppAuthorizationStore, MppError, PaymentReceipt,
    PreparedSponsoredCharge, ReceiptInput, ReconciliationResult, RequestContext, TESTNET_NETWORK,
    error::replay_error,
};

/// The tool that prepares a charge.
///
/// The preparation policy of both surfaces names it. The tool attributes of the
/// MCP server need the literal name.
pub const PREPARE_TOOL: &str = "stellar_mpp_charge_prepare";

/// The tool that commits a charge.
///
/// The commit policy of both surfaces and the authorization audit row name it,
/// and the MCP server binds the nonce of a prepared charge to it. The tool
/// attributes of the MCP server need the literal name.
pub const COMMIT_TOOL: &str = "stellar_mpp_charge_commit";

/// Policy result that controls whether a prepared authorization is immediately
/// committable or must enter the wallet-owned approval spine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalDisposition {
    /// Policy allowed the exact validated value effect.
    Allow,
    /// Policy requires explicit operator approval.
    RequireApproval,
}

/// Prepare result shared by CLI and MCP.
///
/// The serialized form carries the approval identifier, because the caller
/// needs it. `Debug` hides it, because it can release the approved charge.
#[derive(Clone, Serialize)]
pub struct AuthorizationPreview {
    /// Opaque durable authorization identifier.
    pub authorization_id: String,
    /// Current lifecycle status.
    pub status: AuthorizationStatus,
    /// Authorization fingerprint in lowercase hex.
    pub authorization_fingerprint: String,
    /// Prepared artifact digest in lowercase hex.
    pub prepared_artifact_hash: String,
    /// Canonical positive token amount.
    pub amount: String,
    /// Asset-contract C-strkey.
    pub currency: String,
    /// Recipient G- or C-strkey.
    pub recipient: String,
    /// Payer G-strkey.
    pub payer: String,
    /// Bound transport name.
    pub transport: String,
    /// Bound authority shown to the operator.
    pub authority: String,
    /// Bound target shown to the operator.
    pub target: String,
    /// Effective challenge expiry as Unix seconds.
    pub expires_at_unix: i64,
    /// Bounded total simulated fee in stroops.
    pub simulated_fee_stroops: u32,
    /// Approval identifier when operator consent is required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

impl fmt::Debug for AuthorizationPreview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationPreview")
            .field("authorization_id", &self.authorization_id)
            .field("status", &self.status)
            .field("authorization_fingerprint", &self.authorization_fingerprint)
            .field("prepared_artifact_hash", &self.prepared_artifact_hash)
            .field("amount", &self.amount)
            .field("currency", &self.currency)
            .field("recipient", &self.recipient)
            .field("payer", &self.payer)
            .field("transport", &self.transport)
            .field("authority", &self.authority)
            .field("target", &self.target)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("simulated_fee_stroops", &self.simulated_fee_stroops)
            .field(
                "approval_id",
                &self.approval_id.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Redacted durable status. It never exposes challenge, XDR, credential,
/// receipt value, or transaction reference.
#[derive(Clone, Debug, Serialize)]
pub struct AuthorizationStatusView {
    /// Opaque durable authorization identifier.
    pub authorization_id: String,
    /// Lifecycle status at the time of the read. An expired charge shows the
    /// status that closes it, also before a prune stores that.
    pub status: AuthorizationStatus,
    /// Last state update as Unix seconds.
    pub updated_at_unix: i64,
    /// Effective challenge expiry as Unix seconds.
    pub expires_at_unix: i64,
    /// Whether policy-window usage was durably accounted.
    pub policy_accounted: bool,
    /// Whether an approval is attached, without exposing the approval value.
    pub approval_required: bool,
    /// Whether a credential was constructed, without exposing it.
    pub credential_constructed: bool,
    /// Whether the trusted host reported a receipt.
    pub receipt_observed: bool,
    /// Independently verified ledger outcome.
    pub ledger_outcome: crate::LedgerOutcome,
    /// Verified ledger failure that the settlement in `ledger_outcome` replaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superseded_failure: Option<crate::LedgerOutcome>,
}

/// Non-secret data passed to the mandatory pre-delivery audit gate.
pub struct AuthorizedCharge<'a> {
    /// Durable authorization record at delivery-pending state.
    pub record: &'a AuthorizationRecord,
    /// Validated payer account.
    pub payer: &'a str,
    /// Exact value effects used at policy evaluation and accounting.
    pub value_effects: &'a ValueEffects,
}

/// Failure stage of a charge the wallet's policy refused.
///
/// The withheld row records the policy's code for this stage and the next one,
/// and `allow` for every other, so the commit and the row share the names.
const POLICY_REFUSAL_STAGE: &str = "policy_refusal";

/// Failure stage of a charge the wallet's policy refused when the refusal could
/// not be stored in the authorization's record.
const POLICY_REFUSAL_PERSIST_FAILED_STAGE: &str = "policy_refusal_persist_failed";

/// Non-secret context for a best-effort withheld-authorization audit event.
pub struct WithheldCharge<'a> {
    /// Durable record after the safest available terminal transition, or the
    /// last record the commit held when that transition fails.
    pub record: &'a AuthorizationRecord,
    /// Closed, wallet-owned failure stage label.
    ///
    /// A failure inside the sponsored commit is `pre_signing` before the sign
    /// call, `signing` from the sign call to just before the signed
    /// re-simulation send, and `resimulation` at or after that send. The
    /// other labels name the gate that refused: `approval_spend`, `policy_refusal`,
    /// `policy_refusal_persist_failed`, `policy_accounting`, `policy_state`,
    /// `credential_encoding`, `delivery_state`, `authorization_audit`, and
    /// `final_state`.
    pub failure_stage: &'static str,
    /// Whether secret-key access may have begun.
    pub key_access_began: bool,
    /// Whether policy budget is conservatively treated as consumed.
    pub policy_budget_consumed: bool,
}

impl std::fmt::Debug for AuthorizedCharge<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthorizedCharge")
            .field("authorization_id", &self.record.authorization_id())
            .field("payer", &"[redacted]")
            .field("value_effects", &self.value_effects)
            .finish()
    }
}

/// Persists a successfully simulated sponsored charge and, when required,
/// creates its dedicated approval entry.
///
/// The caller must evaluate policy from [`crate::mpp_value_effects`] before
/// invoking this function with a validated challenge.
///
/// The insert into `approval_store` also removes the expired spent approvals of
/// charges that no commit can claim again.
///
/// # Errors
///
/// Returns `mpp.network_forbidden` for any passphrase other than testnet.
/// Fails closed on approval validation/persistence or MPP state integrity and
/// I/O errors.
#[allow(
    clippy::too_many_arguments,
    reason = "the persistence boundary keeps each security-relevant input explicit"
)]
pub fn persist_prepared_authorization(
    profile_name: &str,
    network_passphrase: &str,
    prepared: &PreparedSponsoredCharge,
    disposition: ApprovalDisposition,
    process_uid: &str,
    now_unix: i64,
    state_store: &MppAuthorizationStore,
    mut approval_store: Option<&mut PendingApprovalStore>,
) -> Result<AuthorizationPreview, MppError> {
    crate::sponsored::require_testnet(network_passphrase)?;
    let mut record =
        AuthorizationRecord::new(profile_name, network_passphrase, prepared, now_unix)?;
    if let Some(approvals) = approval_store.as_deref_mut() {
        let states = state_store.states_by_approval_nonce()?;
        approvals.allow_collection_with(|entry| {
            states
                .get(&entry.approval_nonce)
                .is_some_and(|status| status.allows_approval_collection())
        });
    }

    if let Some(existing) = state_store.find_for_prepare(&record, now_unix)? {
        if disposition == ApprovalDisposition::RequireApproval
            && existing.approval_nonce().is_none()
        {
            if existing.status() != AuthorizationStatus::Ready {
                return Err(MppError::state_unavailable());
            }
            let existing_prepared = existing.prepared_charge()?;
            let approval_nonce = insert_pending_approval(
                &mut approval_store,
                &existing,
                &existing_prepared,
                profile_name,
                network_passphrase,
                process_uid,
                now_unix,
            )?;
            let pending_record = state_store.mark_approval_pending(
                existing.authorization_id(),
                approval_nonce,
                now_unix,
            )?;
            return preview(&pending_record);
        }
        return preview(&existing);
    }

    match disposition {
        ApprovalDisposition::Allow => record.allow_commit(now_unix)?,
        ApprovalDisposition::RequireApproval => {
            let approval_nonce = insert_pending_approval(
                &mut approval_store,
                &record,
                prepared,
                profile_name,
                network_passphrase,
                process_uid,
                now_unix,
            )?;
            record.require_approval(approval_nonce, now_unix)?;
        }
    }

    let persisted = state_store.insert_prepared(record, now_unix)?;
    preview(&persisted)
}

/// Converts Unix seconds to milliseconds.
///
/// # Errors
///
/// Returns `mpp.state_unavailable` for a negative time or an overflow.
pub fn unix_secs_to_ms(unix_secs: i64) -> Result<u64, MppError> {
    u64::try_from(unix_secs)
        .ok()
        .and_then(|secs| secs.checked_mul(1_000))
        .ok_or_else(MppError::state_unavailable)
}

fn insert_pending_approval(
    approval_store: &mut Option<&mut PendingApprovalStore>,
    record: &AuthorizationRecord,
    prepared: &PreparedSponsoredCharge,
    profile_name: &str,
    network_passphrase: &str,
    process_uid: &str,
    now_unix: i64,
) -> Result<String, MppError> {
    let store = approval_store
        .take()
        .ok_or_else(MppError::state_unavailable)?;
    let pending = new_pending_approval(
        record,
        prepared,
        profile_name,
        network_passphrase,
        process_uid,
        now_unix,
    )?;
    let approval_nonce = pending.approval_nonce.clone();
    let created_at_unix_ms = pending.created_at_unix_ms;
    store
        .insert(pending, created_at_unix_ms)
        .map_err(|_error| MppError::state_unavailable())?;
    Ok(approval_nonce)
}

/// Builds the pending approval of `record`, with the digests that let every
/// approval surface check its displayed terms against the record's
/// fingerprint.
///
/// The chain id is the network `network_passphrase` names; a passphrase of no
/// known network is a state error. The entry is checked before it is returned,
/// so a prepared charge never yields an inconsistent entry.
fn new_pending_approval(
    record: &AuthorizationRecord,
    prepared: &PreparedSponsoredCharge,
    profile_name: &str,
    network_passphrase: &str,
    process_uid: &str,
    now_unix: i64,
) -> Result<PendingApproval, MppError> {
    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::approval::ApprovalKind;
    use stellar_agent_core::approval::mpp::{MppAuthorizationContext, verify_mpp_entry_terms};
    use stellar_agent_core::profile::caip2::Caip2;

    let chain_id =
        Caip2::from_passphrase(network_passphrase).ok_or_else(MppError::state_unavailable)?;
    let (transport, authority, target) = context_terms(prepared.selected().context());
    // The entry takes the expiry in seconds and compares it in milliseconds.
    let challenge_expiry = unix_secs_to_ms(prepared.selected().effective_expires_at())? / 1_000;
    let mut entry = PendingApproval::new_mpp_charge_pending_at(
        *record.fingerprint(),
        *prepared.artifact_hash(),
        profile_name.to_owned(),
        chain_id.caip2_str().to_owned(),
        prepared.payer().to_owned(),
        transport,
        authority,
        target,
        prepared.selected().request().amount_decimal().to_owned(),
        prepared.selected().request().currency().to_owned(),
        prepared.selected().request().recipient().to_owned(),
        challenge_expiry,
        prepared.simulated_fee_stroops(),
        process_uid.to_owned(),
        stellar_agent_core::approval::store::MPP_APPROVAL_MAX_TTL_MS,
        unix_secs_to_ms(now_unix)?,
    )
    .map_err(|_error| MppError::state_unavailable())?;
    if let ApprovalKind::MppChargeSimulated {
        authorization_context,
        ..
    } = &mut entry.kind
    {
        *authorization_context = Some(MppAuthorizationContext {
            context_digest: prepared.selected().context().digest()?,
            network_passphrase_hash: Sha256::digest(network_passphrase.as_bytes()).into(),
            challenge_digest: *prepared.selected().challenge_digest(),
        });
    }
    verify_mpp_entry_terms(&entry.kind).map_err(|_error| MppError::state_unavailable())?;
    Ok(entry)
}

/// Checks the displayed request and simulated fee against the authenticated
/// charge. The fingerprint covers the context by digest and omits the fee.
fn require_displayed_context(
    approvals: &PendingApprovalStore,
    approval_nonce: &str,
    prepared: &PreparedSponsoredCharge,
) -> Result<(), MppError> {
    let Some(stellar_agent_core::approval::ApprovalKind::MppChargeSimulated {
        transport,
        authority,
        target,
        simulated_fee_stroops,
        ..
    }) = approvals.get(approval_nonce).map(|entry| &entry.kind)
    else {
        return Err(MppError::approval_invalid());
    };
    let (prepared_transport, prepared_authority, prepared_target) =
        context_terms(prepared.selected().context());
    if *transport != prepared_transport
        || *authority != prepared_authority
        || *target != prepared_target
        || *simulated_fee_stroops != prepared.simulated_fee_stroops()
    {
        return Err(MppError::approval_invalid());
    }
    Ok(())
}

/// Loads a redacted durable status view. Expiry is derived from the caller's
/// captured clock without mutating state; only the explicit prune operation
/// persists and removes expired replay markers.
///
/// # Errors
///
/// Returns `mpp.authorization_not_found` when the store holds no record under
/// `authorization_id`, and `mpp.state_unavailable` when the identifier is
/// malformed or the store cannot be read and verified.
pub fn authorization_status(
    state_store: &MppAuthorizationStore,
    authorization_id: &str,
    now_unix: i64,
) -> Result<AuthorizationStatusView, MppError> {
    let record = state_store.load(authorization_id)?;
    let status = record
        .expired_status(now_unix)
        .unwrap_or_else(|| record.status());
    Ok(AuthorizationStatusView {
        authorization_id: record.authorization_id().to_owned(),
        status,
        updated_at_unix: record.updated_at(),
        expires_at_unix: record.expires_at(),
        policy_accounted: record.policy_accounted(),
        approval_required: record.approval_nonce().is_some(),
        credential_constructed: record.credential_constructed(),
        receipt_observed: record.host_observation().is_some(),
        ledger_outcome: record.ledger_outcome().clone(),
        superseded_failure: record.superseded_failure().cloned(),
    })
}

/// Failure at the policy accounting gate before signing.
#[derive(Debug)]
pub enum BeforeSignError {
    /// Policy refused admission and no window usage was written.
    PolicyRefused(MppError),
    /// Accounting failed and window usage may have been written.
    Accounting(MppError),
}

/// Retains a typed policy refusal, a denial or a total-budget epoch refusal,
/// across the service's MPP error boundary.
///
/// A denial or an epoch refusal is stored in `refusal` and returns
/// [`BeforeSignError::PolicyRefused`]; every other accounting failure returns
/// [`BeforeSignError::Accounting`]. Both carry the uniform state refusal.
pub fn accounting_error(
    error: stellar_agent_network::policy_state::WindowStoreError,
    refusal: &std::sync::Mutex<Option<stellar_agent_core::error::WalletError>>,
) -> BeforeSignError {
    use stellar_agent_core::error::WalletError;
    let typed = match error {
        stellar_agent_network::policy_state::WindowStoreError::PolicyDenied { reason } => {
            Some(WalletError::PolicyDenied { reason })
        }
        other => other.total_epoch_error().map(WalletError::Validation),
    };
    if let Some(typed) = typed {
        if let Ok(mut slot) = refusal.lock() {
            *slot = Some(typed);
        }
        BeforeSignError::PolicyRefused(MppError::state_unavailable())
    } else {
        BeforeSignError::Accounting(MppError::state_unavailable())
    }
}

/// Opens the pending-approval store of the profile for one step of a commit.
///
/// The commit drops the store before it sends a request, so that `approve` and
/// `approve serve` can use it meanwhile.
pub type ApprovalStoreOpener<'a> =
    dyn Fn() -> Result<PendingApprovalStore, MppError> + Send + Sync + 'a;

/// Opens the approval store of `profile_name` in `approval_dir`, the folder as
/// the calling surface resolved it. It retries while another holder has the
/// lock, because `approve` holds it only briefly.
///
/// # Errors
///
/// Returns `mpp.state_unavailable`, with a message of its own for a lock that
/// is still held after the retries. A folder or a store that cannot be read is
/// no invalid approval, because nobody could read the approval.
pub fn open_mpp_approval_store(
    approval_dir: Result<PathBuf, StateDirError>,
    profile_name: &str,
) -> Result<PendingApprovalStore, MppError> {
    let approval_dir = approval_dir.map_err(|error| {
        tracing::debug!(%error, "mpp approval folder not found");
        MppError::state_unavailable()
    })?;
    open_with_retry(
        &approval_dir.join(format!("{profile_name}.toml")),
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|error| match error {
        ApprovalError::WriterLocked => MppError::state_locked(),
        error => {
            tracing::debug!(%error, "mpp approval store open failed");
            MppError::state_unavailable()
        }
    })
}

/// Runs [`verify_pending_approval`] and closes the approval store before it
/// returns, so no later key or network read runs under the store's lock.
///
/// `open_approvals` is `None` when the charge carries no approval.
///
/// # Errors
///
/// Returns the error of `open_approvals` and those of
/// [`verify_pending_approval`].
pub fn open_and_verify_approval(
    state_store: &MppAuthorizationStore,
    open_approvals: Option<&ApprovalStoreOpener<'_>>,
    approval_key: Option<&[u8; 32]>,
    binding: &AttestationBinding<'_>,
    authorization_id: &str,
    now_unix: i64,
) -> Result<AuthorizationRecord, MppError> {
    let approvals = open_approvals.map(|open| open()).transpose()?;
    verify_pending_approval(
        state_store,
        approvals.as_ref(),
        approval_key,
        binding,
        authorization_id,
        now_unix,
    )
}

/// Claims, accounts, signs, audits, and releases one credential.
///
/// `open_approvals` is `None` when the charge carries no approval. The approval
/// is verified before the ledger read and again after it, together with the
/// claim, so that a rejection or an expiry during the read wins. The approval
/// is spent right after the claim, before `before_sign` runs.
///
/// The second check, the claim and the lifetime of the signature use the time
/// after the ledger read: `now_unix` plus the seconds the read took. No other
/// wait is counted, so the caller reads `now_unix` directly before the call.
///
/// `before_sign` must re-evaluate policy and durably record window usage for
/// the supplied exact `ValueEffects`. `before_delivery` is the mandatory audit
/// gate; its failure withholds the already-built credential. `on_withheld`
/// runs exactly once for every failure after the claim.
///
/// The caller refuses a protected profile before this call.
///
/// # Errors
///
/// Returns `mpp.network_forbidden` for any passphrase other than testnet.
/// Returns the refusals of a challenge too close to its expiry and of a failed
/// ledger read before the claim, which leaves the authorization usable. The
/// error of `open_approvals` and an approval that became invalid during the
/// ledger read also leave the charge unclaimed. An approval that cannot be
/// saved as spent ends the charge as failed with `mpp.state_unavailable`.
/// Fails closed on missing/invalid approval, replay, policy/accounting gate,
/// signing/re-simulation, state persistence, or delivery-audit failure. The
/// error is the one that stopped the commit: a transition that fails while
/// that outcome is saved is logged and does not replace it. A verified ledger
/// result that is stored while the commit runs closes the record: the commit
/// then returns `mpp.authorization_replayed` and no credential.
#[allow(
    clippy::too_many_arguments,
    reason = "security gates are explicit injected boundaries"
)]
pub async fn commit_authorization<BeforeSign, BeforeDelivery, OnWithheld>(
    state_store: &MppAuthorizationStore,
    open_approvals: Option<&ApprovalStoreOpener<'_>>,
    approval_key: Option<&[u8; 32]>,
    binding: &stellar_agent_core::approval::AttestationBinding<'_>,
    authorization_id: &str,
    now_unix: i64,
    network_passphrase: &str,
    signer: &(dyn Signer + Send + Sync),
    rpc: &(dyn crate::SponsoredRpc + Send + Sync),
    before_sign: BeforeSign,
    before_delivery: BeforeDelivery,
    mut on_withheld: OnWithheld,
) -> Result<crate::CredentialOutput, MppError>
where
    BeforeSign: FnOnce(
        &AuthorizationRecord,
        &PreparedSponsoredCharge,
        &ValueEffects,
    ) -> Result<(), BeforeSignError>,
    BeforeDelivery: FnOnce(&AuthorizedCharge<'_>) -> Result<(), MppError>,
    OnWithheld: FnMut(&WithheldCharge<'_>),
{
    crate::sponsored::require_testnet(network_passphrase)?;
    let checked = open_and_verify_approval(
        state_store,
        open_approvals,
        approval_key,
        binding,
        authorization_id,
        now_unix,
    )?;

    let prepared = checked.prepared_charge()?;
    // The read precedes the claim, so a failed request leaves the
    // authorization usable and books nothing.
    let read = crate::sponsored::latest_ledger_for_commit(&prepared, now_unix, rpc).await?;
    let payer = prepared.payer().to_owned();
    // The owner can reject the approval during the read, so it is verified
    // again, and one open store covers this check, the claim and the spending.
    let approvals = open_approvals.map(|open| open()).transpose()?;
    let checked = verify_pending_approval(
        state_store,
        approvals.as_ref(),
        approval_key,
        binding,
        authorization_id,
        read.finished_unix,
    )?;
    let mut record = state_store.claim(
        authorization_id,
        read.finished_unix,
        Some((&checked, prepared.artifact_hash())),
    )?;
    let spent = approvals
        .zip(record.approval_nonce())
        .is_none_or(|(approvals, nonce)| {
            let subject = approval_subject(record.fingerprint(), prepared.artifact_hash());
            spend_approval(approvals, nonce, &subject)
        });
    if !spent {
        notify_withheld(
            &record,
            state_store.mark_failed(authorization_id, now_unix),
            "approval_spend",
            false,
            false,
            &mut on_withheld,
        );
        return Err(MppError::state_unavailable());
    }
    let effects = crate::mpp_value_effects(prepared.selected());
    if let Err(error) = before_sign(&record, &prepared, &effects) {
        return match error {
            BeforeSignError::PolicyRefused(error) => {
                let refused = state_store.mark_refused(authorization_id, now_unix);
                let failure_stage = if refused.is_ok() {
                    POLICY_REFUSAL_STAGE
                } else {
                    POLICY_REFUSAL_PERSIST_FAILED_STAGE
                };
                notify_withheld(
                    &record,
                    refused,
                    failure_stage,
                    false,
                    false,
                    &mut on_withheld,
                );
                Err(error)
            }
            BeforeSignError::Accounting(error) => {
                notify_withheld(
                    &record,
                    state_store.mark_indeterminate(authorization_id, now_unix),
                    "policy_accounting",
                    false,
                    true,
                    &mut on_withheld,
                );
                Err(error)
            }
        };
    }
    record = match state_store.mark_policy_accounted(authorization_id) {
        Ok(record) => record,
        Err(error) => {
            notify_withheld(
                &record,
                state_store.mark_indeterminate(authorization_id, now_unix),
                "policy_state",
                false,
                true,
                &mut on_withheld,
            );
            return Err(error);
        }
    };

    // The withheld row names the side of the signed re-simulation send the
    // error came from. `pre_signing` is before the sign call, `signing` from
    // the sign call to just before the send, and `resimulation` at or after it.
    let (credential, request) = match crate::sponsored::commit_sponsored_staged(
        prepared,
        read,
        network_passphrase,
        signer,
        rpc,
    )
    .await
    {
        Ok(credential) => credential,
        Err((error, stage)) => {
            notify_withheld(
                &record,
                state_store.mark_indeterminate(authorization_id, now_unix),
                stage.label(),
                stage.key_access_began(),
                true,
                &mut on_withheld,
            );
            return Err(error);
        }
    };
    (|| {
        let credential_bytes = match serde_json::to_vec(&credential) {
            Ok(bytes) => bytes,
            Err(_error) => {
                notify_withheld(
                    &record,
                    state_store.mark_indeterminate(authorization_id, now_unix),
                    "credential_encoding",
                    true,
                    true,
                    &mut on_withheld,
                );
                return Err(MppError::state_unavailable());
            }
        };
        let digest: [u8; 32] = Sha256::digest(&credential_bytes).into();
        drop(credential_bytes);
        record = match state_store.mark_delivery_pending(authorization_id, digest, now_unix) {
            Ok(record) => record,
            Err(error) => {
                notify_withheld(
                    &record,
                    state_store.mark_indeterminate(authorization_id, now_unix),
                    "delivery_state",
                    true,
                    true,
                    &mut on_withheld,
                );
                return Err(error);
            }
        };

        if let Err(error) = before_delivery(&AuthorizedCharge {
            record: &record,
            payer: &payer,
            value_effects: &effects,
        }) {
            notify_withheld(
                &record,
                state_store.mark_authorized_withheld(authorization_id, now_unix),
                "authorization_audit",
                true,
                true,
                &mut on_withheld,
            );
            return Err(error);
        }
        if let Err(error) = state_store.mark_authorized(authorization_id, now_unix) {
            notify_withheld(
                &record,
                state_store.mark_authorized_withheld(authorization_id, now_unix),
                "final_state",
                true,
                true,
                &mut on_withheld,
            );
            return Err(error);
        }
        Ok(credential)
    })()
    .map_err(|mut error: MppError| {
        error.request = Some(request);
        error
    })
}

/// Saves the approval of a claimed charge as spent on `subject`, closes the
/// store, and returns whether the spent entry was saved.
fn spend_approval(mut approvals: PendingApprovalStore, nonce: &str, subject: &[u8; 32]) -> bool {
    match approvals.consume(nonce, &hex::encode(subject), ConsumedOutcome::Unknown) {
        Ok(true) => true,
        Ok(false) => {
            tracing::warn!("mpp: the approval of a claimed charge is absent or already spent");
            false
        }
        Err(error) => {
            tracing::warn!(%error, "mpp: the approval of a claimed charge was not saved as spent");
            false
        }
    }
}

/// Reports a withheld charge once, with the record its terminal `transition`
/// returned. A failed transition is logged, and `held` is reported instead.
fn notify_withheld<OnWithheld>(
    held: &AuthorizationRecord,
    transition: Result<AuthorizationRecord, MppError>,
    failure_stage: &'static str,
    key_access_began: bool,
    policy_budget_consumed: bool,
    on_withheld: &mut OnWithheld,
) where
    OnWithheld: FnMut(&WithheldCharge<'_>),
{
    let saved = transition
        .inspect_err(|error| {
            tracing::warn!(
                failure_stage,
                code = error.code(),
                "mpp: the state of a withheld authorization was not saved"
            );
        })
        .ok();
    on_withheld(&WithheldCharge {
        record: saved.as_ref().unwrap_or(held),
        failure_stage,
        key_access_began,
        policy_budget_consumed,
    });
}

/// Failure returned by [`commit_with_audit`].
#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    /// Protected profile, policy accounting or audit refusal that keeps its
    /// wallet code.
    #[error(transparent)]
    Wallet(WalletError),
    /// MPP lifecycle, approval, signing, simulation, or state refusal.
    #[error(transparent)]
    Mpp(MppError),
}

impl CommitError {
    fn from_service(error: MppError, refusal: Option<WalletError>) -> Self {
        match refusal {
            Some(wallet) => CommitError::Wallet(match error.request {
                Some(request) => WalletError::AfterSignedRequest(Box::new(wallet), request),
                None => wallet,
            }),
            None => CommitError::Mpp(error),
        }
    }
}

fn authorization_id_hash(authorization_id: &str) -> String {
    hex::encode(Sha256::digest(authorization_id.as_bytes()))
}

/// Claims, books policy usage, signs, audits, and releases one credential.
///
/// Wraps [`commit_authorization`] with policy-window booking, the mandatory
/// pre-delivery authorization audit row, and the best-effort withheld audit
/// row.
///
/// The caller is trusted to pair the arguments:
///
/// - `engine`, `state_store`, `binding`, `profile` and `profile_name` belong to
///   one profile. The name selects the window file, so a wrong name books the
///   charge into the window of another profile.
/// - `descriptor` is the one of [`COMMIT_TOOL`], the tool the authorization row
///   names.
/// - `audit_binding` is [`BindingCheck::Enforce`] for a persisted profile and
///   [`BindingCheck::CheckOnly`] for a synthesized one.
///
/// The caller reads `now_unix` directly before the call, as
/// [`commit_authorization`] requires.
///
/// The caller drains the audit outbox before the call, so that a queued consent
/// row is in the log before the signing key is used, unless the drain defers
/// the batch.
///
/// # Errors
///
/// Returns [`CommitError::Wallet`] for a protected `profile` before any other
/// check, with `network.mainnet_write_forbidden` on mainnet and
/// `profile.protected_writes_unavailable` on testnet. It also returns it on a
/// typed policy-accounting or audit-log refusal, and [`CommitError::Mpp`] on any
/// other commit failure.
#[allow(
    clippy::too_many_arguments,
    reason = "security gates and audit context stay explicit at the commit boundary"
)]
pub async fn commit_with_audit(
    state_store: &MppAuthorizationStore,
    open_approvals: Option<&ApprovalStoreOpener<'_>>,
    approval_key: Option<&[u8; 32]>,
    binding: &AttestationBinding<'_>,
    authorization_id: &str,
    now_unix: i64,
    network_passphrase: &str,
    signer: &(dyn Signer + Send + Sync),
    rpc: &(dyn crate::SponsoredRpc + Send + Sync),
    engine: &dyn PolicyEngine,
    descriptor: &ToolDescriptor,
    profile: &Profile,
    profile_name: &str,
    audit_binding: BindingCheck,
) -> Result<crate::CredentialOutput, CommitError> {
    refuse_unsupported_write(profile_name, profile.protection_requirements())
        .map_err(CommitError::Wallet)?;
    // Policy and audit refusals retain their wallet code while the MPP
    // service withholds the credential at its accounting or delivery gate.
    let wallet_refusal: Mutex<Option<WalletError>> = Mutex::new(None);
    commit_authorization(
        state_store,
        open_approvals,
        approval_key,
        binding,
        authorization_id,
        now_unix,
        network_passphrase,
        signer,
        rpc,
        |_record, _prepared, effects| {
            stellar_agent_network::policy_state::record_authorized_window_state(
                engine,
                descriptor,
                profile,
                profile_name,
                &ValueClass::Value(effects.clone()),
            )
            .map_err(|error| accounting_error(error, &wallet_refusal))
        },
        |authorized| {
            let entry = AuditEntry::new_mpp_charge_authorized(
                COMMIT_TOOL,
                TESTNET_NETWORK,
                authorization_id_hash(authorized.record.authorization_id()),
                hex::encode(authorized.record.fingerprint()),
                authorized
                    .value_effects
                    .legs()
                    .iter()
                    .map(ValueLegRecord::from)
                    .collect(),
                RedactedStrkey::from_full(authorized.payer),
                authorized.record.approval_nonce().is_some(),
                PolicyDecision::Allow,
                uuid::Uuid::new_v4().to_string(),
            );
            audit_acquisition::write_strict(profile, profile_name, audit_binding, entry).map_err(
                |error| {
                    if let Ok(mut slot) = wallet_refusal.lock() {
                        *slot = Some(error);
                    }
                    MppError::state_unavailable()
                },
            )
        },
        |withheld| {
            let policy_decision = match withheld.failure_stage {
                POLICY_REFUSAL_STAGE | POLICY_REFUSAL_PERSIST_FAILED_STAGE => {
                    // The caller still needs the refusal, so it stays in place.
                    let code = wallet_refusal
                        .lock()
                        .ok()
                        .and_then(|slot| slot.as_ref().map(WalletError::code));
                    PolicyDecision::Deny(code.unwrap_or(withheld.failure_stage).to_owned())
                }
                _ => PolicyDecision::Allow,
            };
            let entry = AuditEntry::new_mpp_authorization_withheld(
                authorization_id_hash(withheld.record.authorization_id()),
                hex::encode(withheld.record.fingerprint()),
                withheld.failure_stage,
                withheld.key_access_began,
                withheld.policy_budget_consumed,
                policy_decision,
                uuid::Uuid::new_v4().to_string(),
            );
            // The primary error is what the caller sees; a withheld row that
            // cannot be written is logged and does not replace it.
            if let Err(error) =
                audit_acquisition::write_strict(profile, profile_name, audit_binding, entry)
            {
                tracing::error!(
                    event_kind = "mpp_authorization_withheld",
                    failure_stage = withheld.failure_stage,
                    code = %error.code(),
                    error = %error,
                    "mpp: the withheld-authorization audit row was not written"
                );
            }
        },
    )
    .await
    .map_err(|error| CommitError::from_service(error, wallet_refusal.into_inner().ok().flatten()))
}

/// Writes the strict `mpp_receipt_observed` audit row for a recorded receipt.
///
/// `receipt` is the result of [`crate::parse_receipt`] on the same `input`, and
/// the caller has recorded it under `authorization_id` with
/// [`MppAuthorizationStore::record_receipt`]. The row takes its transport from
/// `input` and names `authorization_id` without a lookup. `profile`,
/// `profile_name` and `audit_binding` pair as in [`commit_with_audit`].
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::write_strict`].
/// The receipt is stored by then: answer with [`stored_without_audit_row`].
pub fn write_receipt_row(
    profile: &Profile,
    profile_name: &str,
    audit_binding: BindingCheck,
    authorization_id: &str,
    receipt: &PaymentReceipt,
    input: &ReceiptInput,
) -> Result<(), WalletError> {
    let source_transport = match input {
        ReceiptInput::Http { .. } => "http",
        ReceiptInput::Mcp { .. } => "mcp",
    };
    let entry = AuditEntry::new_mpp_receipt_observed(
        authorization_id_hash(authorization_id),
        hex::encode(receipt.digest()),
        stellar_agent_network::redact_tx_hash(receipt.reference()),
        source_transport,
        receipt.status(),
        uuid::Uuid::new_v4().to_string(),
    );
    audit_acquisition::write_strict(profile, profile_name, audit_binding, entry)
}

/// Writes the strict `mpp_settlement_reconciled` audit row for a verified
/// ledger reconciliation result.
///
/// `result` is the value [`crate::reconcile_transaction`] returned for this
/// profile. Its fields are public, and this function does not prove them
/// against the ledger or the store. `profile`, `profile_name` and
/// `audit_binding` pair as in [`commit_with_audit`].
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::write_strict`].
/// The outcome is stored by then: answer with [`stored_without_audit_row`].
pub fn write_settlement_row(
    profile: &Profile,
    profile_name: &str,
    audit_binding: BindingCheck,
    result: &ReconciliationResult,
) -> Result<(), WalletError> {
    let entry = AuditEntry::new_mpp_settlement_reconciled(
        authorization_id_hash(&result.authorization_id),
        result.transaction_reference_redacted.as_str(),
        result.ledger,
        result.outcome.as_str(),
        uuid::Uuid::new_v4().to_string(),
    );
    audit_acquisition::write_strict(profile, profile_name, audit_binding, entry)
}

/// What a call stored before its audit row failed, with the name of the tool or
/// command its caller uses next.
#[derive(Clone, Copy, Debug)]
pub enum StoredChange<'a> {
    /// A receipt. The caller reconciles the payment with `reconcile`.
    Receipt {
        /// The tool or command that reconciles a transaction.
        reconcile: &'a str,
    },
    /// The outcome of a reconciled transaction. The caller reads it with
    /// `status`.
    LedgerOutcome {
        /// The tool or command that shows the status of an authorization.
        status: &'a str,
    },
}

/// Renders the `error` of [`write_receipt_row`] or [`write_settlement_row`]
/// after `change` is stored under `authorization_id`.
///
/// The answer keeps the audit code and text, and says that the state is stored
/// and how to write the missing row. Its details carry `state_stored: true` and
/// `authorization_id`, so a caller does not take the call for undone.
#[must_use]
pub fn stored_without_audit_row(
    error: &WalletError,
    authorization_id: &str,
    change: StoredChange<'_>,
) -> Envelope<()> {
    let audit = error.message();
    let message = match change {
        StoredChange::Receipt { reconcile } => format!(
            "{audit}. The receipt is stored; its audit row is not confirmed. When the audit log \
             works again, repeat this call with the same receipt to write the row. Then call \
             {reconcile}."
        ),
        StoredChange::LedgerOutcome { status } => format!(
            "{audit}. The outcome is stored; its audit row is not confirmed. Read it with \
             {status}. When the audit log works again, repeat this call to write the row."
        ),
    };
    Envelope::err_raw_with_details(
        error.code(),
        message,
        serde_json::json!({ "state_stored": true, "authorization_id": authorization_id }),
    )
}

/// Returns the checked record without changing its state. Every commit checks
/// the attestation, request context and simulated fee again, including retries
/// of ready records with an approval nonce.
///
/// # Errors
///
/// Returns `mpp.approval_invalid` for missing, expired or mismatched approval,
/// or a replay or state error if the record cannot be used.
pub fn verify_pending_approval(
    state_store: &MppAuthorizationStore,
    approval_store: Option<&PendingApprovalStore>,
    approval_key: Option<&[u8; 32]>,
    binding: &stellar_agent_core::approval::AttestationBinding<'_>,
    authorization_id: &str,
    now_unix: i64,
) -> Result<AuthorizationRecord, MppError> {
    let record = state_store.load(authorization_id)?;
    match record.status() {
        AuthorizationStatus::Ready if record.approval_nonce().is_none() => return Ok(record),
        AuthorizationStatus::Ready | AuthorizationStatus::ApprovalPending => {}
        _ => return Err(replay_error()),
    }
    let nonce = record
        .approval_nonce()
        .ok_or_else(MppError::approval_invalid)?;
    let approvals = approval_store.ok_or_else(MppError::approval_invalid)?;
    let key = approval_key.ok_or_else(MppError::approval_invalid)?;
    let prepared = record.prepared_charge()?;
    require_displayed_context(approvals, nonce, &prepared)?;
    let now_ms = unix_secs_to_ms(now_unix)?;
    if !approvals.verify_mpp_charge_attestation(
        key,
        binding,
        nonce,
        record.fingerprint(),
        prepared.artifact_hash(),
        now_ms,
    ) {
        return Err(MppError::approval_invalid());
    }
    Ok(record)
}

fn preview(record: &AuthorizationRecord) -> Result<AuthorizationPreview, MppError> {
    let prepared = record.prepared_charge()?;
    let (transport, authority, target) = context_terms(prepared.selected().context());
    Ok(AuthorizationPreview {
        authorization_id: record.authorization_id().to_owned(),
        status: record.status(),
        authorization_fingerprint: hex::encode(record.fingerprint()),
        prepared_artifact_hash: hex::encode(prepared.artifact_hash()),
        amount: prepared.selected().request().amount_decimal().to_owned(),
        currency: prepared.selected().request().currency().to_owned(),
        recipient: prepared.selected().request().recipient().to_owned(),
        payer: prepared.payer().to_owned(),
        transport,
        authority,
        target,
        expires_at_unix: record.expires_at(),
        simulated_fee_stroops: prepared.simulated_fee_stroops(),
        approval_id: record.approval_nonce().map(ToOwned::to_owned),
    })
}

fn context_terms(context: &RequestContext) -> (String, String, String) {
    match context {
        // The displayed target strips the query and fragment: query values may
        // carry sensitive request data and must not reach approval summaries
        // or previews. Replay binding is unaffected; the full canonical
        // resource stays in the context digest and fingerprint.
        RequestContext::Http(http) => (
            "http".to_owned(),
            http.origin().to_owned(),
            http.display_resource(),
        ),
        RequestContext::Mcp(mcp) => (
            "mcp".to_owned(),
            mcp.server_identity().to_owned(),
            mcp.target().to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    use std::{
        path::{Path, PathBuf},
        sync::{Arc, Barrier},
    };

    use serde_json::json;
    use stellar_agent_core::{
        approval::store::MPP_APPROVAL_MAX_TTL_MS,
        policy::{McpToolRegistration, NoopPolicyEngine, ToolValueKind},
        profile::{ProtectionSetting, caip2::TESTNET_PASSPHRASE},
        protocol_consts::ESTIMATED_LEDGER_CLOSE_SECONDS,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{
        CredentialOutput, ReceiptInput,
        challenge::tests::{mcp_challenge, mcp_input, request},
        limits::{MAX_CHALLENGE_LIFETIME_SECS, MIN_CHALLENGE_LIFETIME_SECS},
        parse_receipt, select_and_validate,
        sponsored::tests::{
            PREPARED_LEDGER, prepared_fixture, prepared_fixture_expiring,
            prepared_fixture_for_resource, prepared_fixture_for_selected, rfc3339,
            signed_expiration,
        },
    };

    const NOW: i64 = 1_700_000_000;

    /// The lifetime of an approval, also used for challenges that end with it.
    const APPROVAL_TTL_SECS: i64 = (MPP_APPROVAL_MAX_TTL_MS / 1_000).cast_signed();

    /// The wait of a slow ledger answer. It is just over one second, because a
    /// commit counts the wait in whole seconds.
    const SLOW_READ: std::time::Duration = std::time::Duration::from_millis(1_050);

    fn store(directory: &TempDir) -> MppAuthorizationStore {
        crate::store::tests::test_store(directory.path().join("mpp.state"), [7; 32])
    }

    /// The key that attests the approvals of these tests.
    const ATTESTATION_KEY: [u8; 32] = [0x42; 32];

    fn binding() -> AttestationBinding<'static> {
        stellar_agent_core::approval::fixtures::standard_binding("mpp-profile")
    }

    /// Opens the store at `path`, which is `<folder>/<name>.toml`, as both
    /// surfaces do.
    fn open_approvals(path: &Path) -> Result<PendingApprovalStore, MppError> {
        open_mpp_approval_store(
            Ok(path.parent().expect("folder").to_path_buf()),
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .expect("name"),
        )
    }

    /// A store that nobody can read is no invalid approval, and it is not busy.
    #[test]
    fn an_unreadable_approval_store_is_unavailable_state() {
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("approvals.toml");
        std::fs::write(&path, "no approval store").expect("damaged store");
        let error = open_approvals(&path).expect_err("a damaged store does not open");
        assert_eq!(error.code(), "mpp.state_unavailable");
        assert_eq!(error.message(), "MPP authorization state is unavailable");
    }

    /// Attests the pending approval `nonce` in the store at `path` as
    /// `stellar-agent approve` does.
    fn attest(path: &Path, nonce: &str) {
        use stellar_agent_core::approval::{
            AttestedApprover, ConsentAudit, ConsentAuthorization, Surface, attest_and_persist,
        };
        let mut approvals = open_approvals(path).expect("approval store");
        let entry = approvals.get(nonce).expect("pending entry").clone();
        let mut audit_writer = stellar_agent_core::audit_log::AuditWriter::open(
            path.with_file_name("audit").join("audit.jsonl"),
            None,
        )
        .expect("audit writer");
        attest_and_persist(
            &mut approvals,
            &entry,
            &ATTESTATION_KEY,
            &binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit_writer),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| Err("MPP cannot persist a toolset grant".to_owned()),
        )
        .expect("attest MPP entry");
    }

    /// A charge prepared at `now` under an attested approval.
    struct ApprovedCharge {
        _directory: TempDir,
        approvals: PathBuf,
        state: MppAuthorizationStore,
        signer: stellar_agent_network::signing::SoftwareSigningKey,
        rpc: crate::sponsored::tests::DeterministicRpc,
        preview: AuthorizationPreview,
        nonce: String,
        now: i64,
    }

    impl ApprovedCharge {
        /// A charge whose challenge expires `lifetime_secs` after the
        /// preparation.
        async fn new(lifetime_secs: i64) -> Self {
            let now =
                i64::try_from(stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000)
                    .expect("timestamp fits i64");
            let directory = TempDir::new().expect("tempdir");
            let state = store(&directory);
            let approvals = directory.path().join("approvals.toml");
            let (prepared, signer, rpc) = prepared_fixture_expiring(now, now + lifetime_secs).await;
            let preview = persist_prepared_authorization(
                "mpp-profile",
                TESTNET_PASSPHRASE,
                &prepared,
                ApprovalDisposition::RequireApproval,
                "424242",
                now,
                &state,
                Some(&mut open_approvals(&approvals).expect("approval store")),
            )
            .expect("persist pending approval");
            let nonce = preview.approval_id.clone().expect("approval nonce");
            attest(&approvals, &nonce);
            Self {
                _directory: directory,
                approvals,
                state,
                signer,
                rpc,
                preview,
                nonce,
                now,
            }
        }

        fn status(&self) -> AuthorizationStatus {
            self.state
                .load(&self.preview.authorization_id)
                .expect("record")
                .status()
        }

        fn entry(&self) -> PendingApproval {
            open_approvals(&self.approvals)
                .expect("approval store")
                .get(&self.nonce)
                .expect("approval entry")
                .clone()
        }

        /// Prepares another charge at `at`, which collects the spent approvals,
        /// and returns whether the approval of this one remains.
        async fn approval_remains_after_a_prepare(&self, at: i64) -> bool {
            let (prepared, _, _) = prepared_fixture_expiring(at, at + APPROVAL_TTL_SECS).await;
            let mut approvals = open_approvals(&self.approvals).expect("approval store");
            persist_prepared_authorization(
                "mpp-profile",
                TESTNET_PASSPHRASE,
                &prepared,
                ApprovalDisposition::RequireApproval,
                "424242",
                at,
                &self.state,
                Some(&mut approvals),
            )
            .expect("persist pending approval");
            approvals.get(&self.nonce).is_some()
        }

        /// Commits at `at` over `rpc`. Returns the withheld events beside the
        /// result, and fails the test when the policy books a refused commit.
        async fn commit(
            &self,
            binding: &AttestationBinding<'_>,
            at: i64,
            rpc: &(dyn crate::SponsoredRpc + Send + Sync),
        ) -> (Result<CredentialOutput, MppError>, Vec<WithheldEvent>) {
            let (result, events, booked) = self.commit_with(binding, at, rpc, || {}).await;
            assert_eq!(booked, result.is_ok(), "only a signed charge books budget");
            (result, events)
        }

        /// Commits as [`Self::commit`] and runs `at_delivery` at the delivery
        /// gate. Returns also whether the policy booked the charge.
        async fn commit_with(
            &self,
            binding: &AttestationBinding<'_>,
            at: i64,
            rpc: &(dyn crate::SponsoredRpc + Send + Sync),
            at_delivery: impl Fn(),
        ) -> (Result<CredentialOutput, MppError>, Vec<WithheldEvent>, bool) {
            let open = || open_approvals(&self.approvals);
            let mut booked = false;
            let mut events = Vec::new();
            let result = commit_authorization(
                &self.state,
                Some(&open),
                Some(&ATTESTATION_KEY),
                binding,
                &self.preview.authorization_id,
                at,
                TESTNET_PASSPHRASE,
                &self.signer,
                rpc,
                |_, _, _| {
                    booked = true;
                    Ok(())
                },
                |_| {
                    at_delivery();
                    Ok(())
                },
                |event| {
                    open().expect("the store is closed before the withheld row is written");
                    events.push((
                        event.failure_stage,
                        event.key_access_began,
                        event.policy_budget_consumed,
                    ));
                },
            )
            .await;
            (result, events, booked)
        }
    }

    /// The stage, key access and budget flags of one withheld event.
    type WithheldEvent = (&'static str, bool, bool);

    /// Runs a step inside each request of a commit and answers as `inner`.
    struct SteppedRpc<'a> {
        inner: &'a crate::sponsored::tests::DeterministicRpc,
        on_ledger_read: &'a (dyn Fn() + Send + Sync),
        on_simulation: &'a (dyn Fn() + Send + Sync),
    }

    #[async_trait::async_trait]
    impl crate::SponsoredRpc for SteppedRpc<'_> {
        async fn simulate(
            &self,
            envelope: &stellar_xdr::TransactionEnvelope,
        ) -> Result<stellar_rpc_client::SimulateTransactionResponse, MppError> {
            (self.on_simulation)();
            self.inner.simulate(envelope).await
        }

        async fn latest_ledger(&self) -> Result<u32, MppError> {
            (self.on_ledger_read)();
            self.inner.latest_ledger().await
        }
    }

    /// The approval store is free during both requests of a commit. The
    /// approval is spent on its subject digest before the charge is signed.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_commit_spends_its_approval_and_locks_no_store_during_a_request() {
        use stellar_agent_core::approval::ApprovalKind;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
        let seen = Mutex::new(Vec::new());
        let look = || {
            seen.lock()
                .expect("seen")
                .push(charge.entry().kind.kind_name());
        };
        let rpc = SteppedRpc {
            inner: &charge.rpc,
            on_ledger_read: &look,
            on_simulation: &look,
        };
        let (result, events) = charge.commit(&binding(), charge.now + 1, &rpc).await;
        result.expect("the approved charge commits");
        assert!(events.is_empty());
        assert_eq!(
            *seen.lock().expect("seen"),
            ["MppChargeSimulated", "Consumed"]
        );
        assert_eq!(charge.status(), AuthorizationStatus::Authorized);
        let record = charge
            .state
            .load(&charge.preview.authorization_id)
            .expect("record");
        let subject = approval_subject(
            record.fingerprint(),
            record.prepared_charge().expect("charge").artifact_hash(),
        );
        assert_eq!(
            charge.entry().kind,
            ApprovalKind::Consumed {
                original_kind_name: "MppChargeSimulated".to_owned(),
                tx_hash: hex::encode(subject),
                outcome: ConsumedOutcome::Unknown,
            }
        );
    }

    /// A change of the approval store during the ledger read is seen before the
    /// claim: nothing is signed and the charge stays unclaimed.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_commit_checks_the_approval_again_after_the_ledger_read() {
        const INVALID: &str = "MPP approval is missing, invalid, or expired";
        const LOCKED: &str = "The MPP state or the approval store is locked";

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        for (change, code, message) in [
            ("rejected", "mpp.approval_invalid", INVALID),
            ("expired", "mpp.approval_invalid", INVALID),
            ("busy", "mpp.state_unavailable", LOCKED),
        ] {
            // The challenge outlives the approval.
            let charge = ApprovedCharge::new(MAX_CHALLENGE_LIFETIME_SECS).await;
            let held = Mutex::new(None);
            let on_ledger_read = || {
                if change == "expired" {
                    std::thread::sleep(SLOW_READ);
                    return;
                }
                let mut approvals = open_approvals(&charge.approvals).expect("the store is free");
                if change == "rejected" {
                    let now_ms = unix_secs_to_ms(charge.now).expect("clock");
                    assert!(
                        approvals
                            .reject(&charge.nonce, now_ms, MPP_APPROVAL_MAX_TTL_MS)
                            .expect("reject")
                    );
                } else {
                    *held.lock().expect("held") = Some(approvals);
                }
            };
            let rpc = SteppedRpc {
                inner: &charge.rpc,
                on_ledger_read: &on_ledger_read,
                on_simulation: &|| unreachable!("nothing is signed"),
            };
            let at = if change == "expired" {
                charge.now + APPROVAL_TTL_SECS - 1
            } else {
                charge.now + 1
            };
            let (result, events) = charge.commit(&binding(), at, &rpc).await;
            let error = result.expect_err(change);
            assert_eq!(error.code(), code, "{change}");
            assert_eq!(error.message(), message, "{change}");
            assert!(events.is_empty(), "{change}: nothing was claimed");
            assert_eq!(
                charge.status(),
                AuthorizationStatus::ApprovalPending,
                "{change}"
            );
        }
    }

    /// The signed entry does not outlive the challenge when the ledger answer is
    /// slow: its lifetime counts from the time after the answer.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_slow_ledger_answer_does_not_extend_the_signature() {
        /// The commit starts this many ledgers before the challenge expires. The
        /// number is whole, so a wait of one second already costs a ledger.
        const REMAINING_LEDGERS: u32 = 12;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
        let rpc = SteppedRpc {
            inner: &charge.rpc,
            on_ledger_read: &|| std::thread::sleep(SLOW_READ),
            on_simulation: &|| {},
        };
        let remaining_secs = i64::from(REMAINING_LEDGERS * ESTIMATED_LEDGER_CLOSE_SECONDS);
        let at = charge.now + APPROVAL_TTL_SECS - remaining_secs;
        let (result, _) = charge.commit(&binding(), at, &rpc).await;
        let CredentialOutput::Http { authorization } = result.expect("commit") else {
            unreachable!("HTTP challenge must produce HTTP credential")
        };
        let signed_ledgers = signed_expiration(&authorization) - PREPARED_LEDGER;
        assert!(
            signed_ledgers < REMAINING_LEDGERS,
            "the entry lives {signed_ledgers} ledgers after the read"
        );
    }

    /// A challenge that comes too close to its expiry during the ledger read
    /// stops the commit before the claim. The approval ends during the read too,
    /// so the code shows that the challenge is checked first.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_challenge_that_runs_out_during_the_ledger_read_signs_nothing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        // The last second in which both the approval and the challenge pass.
        let last_second = APPROVAL_TTL_SECS - 1;
        let charge = ApprovedCharge::new(last_second + MIN_CHALLENGE_LIFETIME_SECS).await;
        let rpc = SteppedRpc {
            inner: &charge.rpc,
            on_ledger_read: &|| std::thread::sleep(SLOW_READ),
            on_simulation: &|| unreachable!("nothing is signed"),
        };
        let (result, events) = charge
            .commit(&binding(), charge.now + last_second, &rpc)
            .await;
        assert_eq!(
            result.expect_err("the challenge ran out").code(),
            "mpp.challenge_expired"
        );
        assert!(events.is_empty(), "nothing was claimed");
        assert_eq!(charge.status(), AuthorizationStatus::ApprovalPending);
    }

    /// An approval that is not saved as spent ends the claimed charge before
    /// the policy books it and before the key is used.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_approval_that_cannot_be_spent_signs_nothing() {
        use stellar_agent_core::approval::store::persist_test_seam::{PersistCall, fail_call};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
        fail_call(
            &charge.approvals,
            PersistCall::CreateTemp,
            std::io::ErrorKind::PermissionDenied,
        );
        let calls = charge.rpc.call_count();
        let (result, events) = charge.commit(&binding(), charge.now + 1, &charge.rpc).await;
        assert_eq!(
            result.expect_err("the approval stays unspent").code(),
            "mpp.state_unavailable"
        );
        assert_eq!(events, [("approval_spend", false, false)]);
        assert_eq!(charge.rpc.call_count(), calls, "nothing was sent");
        assert_eq!(charge.status(), AuthorizationStatus::Failed);

        // An absent entry is a `consume` that returns `false`, which ends the
        // commit in the same way.
        let approvals = open_approvals(&charge.approvals).expect("approval store");
        assert!(!spend_approval(
            approvals,
            "absent_nonce_value_123",
            &[1; 32]
        ));
    }

    /// The endpoint sees the signed entry before the commit ends, so a ledger
    /// result can arrive while the commit runs. The commit then returns no
    /// credential, keeps the settled record, and gives back neither the budget
    /// nor the approval.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_ledger_result_during_a_commit_ends_it_without_a_credential() {
        use AuthorizationStatus::{Authorizing, DeliveryPending};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        for (interrupted, stage) in [
            (Authorizing, "delivery_state"),
            (DeliveryPending, "final_state"),
        ] {
            let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
            let id = &charge.preview.authorization_id;
            let saved = || {
                serde_json::to_value(charge.state.load(id).expect("record")).expect("record JSON")
            };
            let settled = Mutex::new(None);
            let settle = |at: AuthorizationStatus| {
                if at != interrupted {
                    return;
                }
                assert_eq!(charge.status(), interrupted);
                let settlement = crate::LedgerOutcome::Settled {
                    ledger: 1_234,
                    reconciled_at: charge.now + 1,
                };
                charge
                    .state
                    .record_ledger_outcome(id, &"a".repeat(64), settlement, charge.now + 1)
                    .expect("the result is stored");
                *settled.lock().expect("settled") = Some(saved());
            };
            let rpc = SteppedRpc {
                inner: &charge.rpc,
                on_ledger_read: &|| {},
                on_simulation: &|| settle(Authorizing),
            };

            let (result, events, booked) = charge
                .commit_with(&binding(), charge.now + 1, &rpc, || settle(DeliveryPending))
                .await;
            assert_eq!(
                result.expect_err("no credential").code(),
                "mpp.authorization_replayed"
            );
            assert!(booked);
            assert_eq!(events, [(stage, true, true)]);
            let record = saved();
            assert_eq!(Some(&record), settled.lock().expect("settled").as_ref());
            assert_eq!(record["status"], "settled");
            assert_eq!(record["policy_accounted"], true);
            assert_eq!(charge.entry().kind.kind_name(), "Consumed");
        }
    }

    /// Preparing a charge removes the expired spent approval of an earlier one.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_prepare_collects_an_expired_spent_approval() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
        let (result, _) = charge.commit(&binding(), charge.now + 1, &charge.rpc).await;
        result.expect("the approved charge commits");
        let expiry = charge.now + APPROVAL_TTL_SECS;
        for (later, remains) in [(expiry - 1, true), (expiry, false)] {
            assert_eq!(
                charge.approval_remains_after_a_prepare(later).await,
                remains
            );
        }
    }

    /// A process that ended during a commit leaves a claimed charge. The status
    /// view and the prune close it at the expiry of the challenge and not
    /// before, and then its spent approval is collected.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_claim_left_behind_is_closed_at_the_expiry() {
        use AuthorizationStatus::{
            AuthorizedWithheld, Authorizing, DeliveryPending, Indeterminate,
        };

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        for (left, closed) in [
            (Authorizing, Indeterminate),
            (DeliveryPending, AuthorizedWithheld),
        ] {
            let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
            let id = &charge.preview.authorization_id;
            let record = charge.state.load(id).expect("record");
            let artifact_hash = *record.prepared_charge().expect("charge").artifact_hash();
            charge
                .state
                .claim(id, charge.now, Some((&record, &artifact_hash)))
                .expect("claim");
            assert!(spend_approval(
                open_approvals(&charge.approvals).expect("approval store"),
                &charge.nonce,
                &approval_subject(record.fingerprint(), &artifact_hash),
            ));
            if left == DeliveryPending {
                charge
                    .state
                    .mark_delivery_pending(id, [1; 32], charge.now)
                    .expect("credential built");
            }

            let expiry = charge.now + APPROVAL_TTL_SECS;
            for (at, status, remains) in [(expiry - 1, left, true), (expiry, closed, false)] {
                let view = authorization_status(&charge.state, id, at).expect("status");
                assert_eq!(view.status, status);
                assert_eq!(charge.state.prune(at).expect("prune"), 0);
                assert_eq!(charge.status(), status);
                assert_eq!(
                    charge.approval_remains_after_a_prepare(at).await,
                    remains,
                    "{status:?}"
                );
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_repeated_challenge_reuses_the_first_authorization() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let mut approvals = PendingApprovalStore::open(directory.path().join("approvals.toml"))
            .expect("approval store");
        let prepare = async |number: u64, now| {
            let mut value = request();
            value["extension"] = json!(number);
            let mut challenge = mcp_challenge(value);
            challenge["expires"] = json!(rfc3339(NOW + MAX_CHALLENGE_LIFETIME_SECS));
            let selected = select_and_validate(&mcp_input(vec![challenge], None), now)
                .expect("valid challenge");
            prepared_fixture_for_selected(selected).await.0
        };
        let persist =
            |prepared: PreparedSponsoredCharge, now, approvals: &mut PendingApprovalStore| {
                persist_prepared_authorization(
                    "mpp-profile",
                    TESTNET_PASSPHRASE,
                    &prepared,
                    ApprovalDisposition::RequireApproval,
                    "424242",
                    now,
                    &state,
                    Some(approvals),
                )
            };
        let first = persist(
            prepare(9_007_199_254_740_992, NOW).await,
            NOW,
            &mut approvals,
        )
        .expect("first pending approval");
        let later = persist(
            prepare(9_007_199_254_740_992, NOW + 10).await,
            NOW + 10,
            &mut approvals,
        )
        .expect("reuse pending approval");
        assert_eq!(later.authorization_id, first.authorization_id);
        assert_eq!(later.approval_id, first.approval_id);
        assert_eq!(approvals.len(), 1);
        let other = persist(
            prepare(9_007_199_254_740_993, NOW + 10).await,
            NOW + 10,
            &mut approvals,
        )
        .expect("second pending approval");
        assert_ne!(other.authorization_id, first.authorization_id);
        let first_nonce = first.approval_id.expect("approval nonce of A");
        let other_nonce = other.approval_id.expect("approval nonce of B");
        assert_ne!(other_nonce, first_nonce);
        assert!(approvals.get(&first_nonce).is_some());
        assert!(approvals.get(&other_nonce).is_some());
        assert_eq!(approvals.len(), 2);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn approval_service_paths_require_the_attested_binding() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let binding = binding();
        let other = AttestationBinding::new("other", "stellar:testnet");
        for commit in [false, true] {
            let charge = ApprovedCharge::new(APPROVAL_TTL_SECS).await;
            let (now, state, rpc, path) =
                (charge.now, &charge.state, &charge.rpc, &charge.approvals);
            let id = &charge.preview.authorization_id;
            let commit_at = async |binding: &AttestationBinding<'_>, at| {
                charge.commit(binding, at, rpc).await.0
            };
            let snapshot = std::fs::read(path).expect("attested entry");
            if commit {
                for (who, at, code) in [
                    (&other, now + 1, "mpp.approval_invalid"),
                    (
                        &binding,
                        charge.preview.expires_at_unix - 20,
                        "mpp.challenge_expired",
                    ),
                ] {
                    let error = commit_at(who, at).await.expect_err(code);
                    assert_eq!(error.code(), code);
                    assert_eq!(charge.status(), AuthorizationStatus::ApprovalPending);
                }
                assert_eq!(rpc.ledger_read_count(), 0, "both refusals send no request");
                commit_at(&binding, now + 1)
                    .await
                    .expect("commit must accept the attested binding");
                let calls = rpc.call_count();
                let mut approvals = open_approvals(path).expect("reopen");
                approvals.allow_collection_with(|entry| {
                    state
                        .load_by_approval_nonce(&entry.approval_nonce)
                        .is_ok_and(|record| record.status() == AuthorizationStatus::Authorized)
                });
                assert_eq!(approvals.gc_expired(u64::MAX).expect("collection"), 1);
                drop(approvals);
                for payload_state in ["collected", "deleted", "restored"] {
                    if payload_state == "deleted" {
                        std::fs::remove_file(path).expect("delete pending file");
                    } else if payload_state == "restored" {
                        std::fs::write(path, &snapshot).expect("restore pending file");
                    }
                    let error = commit_at(&binding, now + 1)
                        .await
                        .expect_err("collected or restored consent remains consumed");
                    assert_eq!(error.code(), "mpp.authorization_replayed");
                    assert_eq!(rpc.call_count(), calls);
                }
            } else {
                let approvals = open_approvals(path).expect("approval store");
                let verify = |binding, at| {
                    verify_pending_approval(
                        state,
                        Some(&approvals),
                        Some(&ATTESTATION_KEY),
                        binding,
                        id,
                        at,
                    )
                };
                let error = verify(&other, now + 1)
                    .expect_err("pending verification must refuse another profile");
                assert_eq!(error.code(), "mpp.approval_invalid");
                let error = verify(&binding, i64::MAX)
                    .expect_err("a time past the millisecond range must refuse");
                assert_eq!(error.code(), "mpp.state_unavailable");
                let verified = verify(&binding, now + 1)
                    .expect("pending verification must accept the attested binding");
                assert_eq!(verified.status(), AuthorizationStatus::ApprovalPending);
                drop(approvals);
                assert_eq!(charge.status(), verified.status());
                state.mark_ready(id, now + 1).expect("previously verified");
                let expired =
                    i64::try_from(charge.entry().expires_at_unix_ms / 1000).expect("expiry") + 1;
                for change in ["expired", "rejected", "removed"] {
                    let mut approvals = open_approvals(path).expect("approval store");
                    if change == "rejected" {
                        assert!(
                            approvals
                                .reject(
                                    &charge.nonce,
                                    unix_secs_to_ms(now).expect("clock"),
                                    MPP_APPROVAL_MAX_TTL_MS
                                )
                                .expect("reject")
                        );
                    } else if change == "removed" {
                        assert!(approvals.remove(&charge.nonce).expect("remove"));
                    }
                    drop(approvals);
                    let at = if change == "expired" {
                        expired
                    } else {
                        now + 1
                    };
                    let error = commit_at(&binding, at).await.expect_err(change);
                    assert_eq!(error.code(), "mpp.approval_invalid", "{change}");
                }
                std::fs::write(path, snapshot).expect("restore live approval");
                commit_at(&binding, now + 1)
                    .await
                    .expect("ready with live approval");
            }
        }
    }

    /// Edits to the displayed context or fee survive attestation. Commit
    /// compares them with the authenticated charge before the record moves.
    #[tokio::test]
    #[serial_test::serial]
    async fn commit_refuses_an_entry_that_shows_another_request_context() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let binding = binding();
        let now = i64::try_from(stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000)
            .expect("timestamp fits i64");
        for (field, commit) in [
            ("transport", true),
            ("authority", true),
            ("target", true),
            ("simulated_fee_stroops", true),
            ("authority", false),
        ] {
            let directory = TempDir::new().expect("tempdir");
            let state = store(&directory);
            let (prepared, signer, rpc) = prepared_fixture(now).await;
            let approvals_path = directory.path().join("approvals.toml");
            let mut approvals =
                PendingApprovalStore::open(approvals_path.clone()).expect("approval store");
            let preview = persist_prepared_authorization(
                "mpp-profile",
                TESTNET_PASSPHRASE,
                &prepared,
                ApprovalDisposition::RequireApproval,
                "424242",
                now,
                &state,
                Some(&mut approvals),
            )
            .expect("persist pending approval");
            drop(approvals);
            let nonce = preview.approval_id.expect("approval nonce");
            let (transport, authority, target) = context_terms(prepared.selected().context());
            let fee = prepared.simulated_fee_stroops();
            let (shown, edited) = match field {
                "simulated_fee_stroops" => (json!(fee), json!(fee + 1)),
                "transport" => (json!(transport), json!("mcp")),
                "authority" => (json!(authority), json!("https://other.example")),
                _ => (json!(target), json!("https://merchant.example/other")),
            };
            let text = std::fs::read_to_string(&approvals_path).expect("approval file");
            let line = format!("{field} = {shown}");
            assert_eq!(text.matches(&line).count(), 1, "{field}: {text}");
            std::fs::write(
                &approvals_path,
                text.replace(&line, &format!("{field} = {edited}")),
            )
            .expect("edit approval file");

            // The fingerprint does not cover the edited field.
            attest(&approvals_path, &nonce);
            let open = || open_approvals(&approvals_path);

            let error = if commit {
                commit_authorization(
                    &state,
                    Some(&open),
                    Some(&ATTESTATION_KEY),
                    &binding,
                    &preview.authorization_id,
                    now + 1,
                    TESTNET_PASSPHRASE,
                    &signer,
                    &rpc,
                    |_, _, _| Ok(()),
                    |_| Ok(()),
                    |_| {},
                )
                .await
                .expect_err("commit must refuse the edited entry")
            } else {
                verify_pending_approval(
                    &state,
                    Some(&open().expect("approval store")),
                    Some(&ATTESTATION_KEY),
                    &binding,
                    &preview.authorization_id,
                    now + 1,
                )
                .expect_err("pending verification must refuse the edited entry")
            };
            assert_eq!(error.code(), "mpp.approval_invalid", "{field}");
            assert_eq!(
                state
                    .load(&preview.authorization_id)
                    .expect("pending state")
                    .status(),
                AuthorizationStatus::ApprovalPending,
                "{field}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn repeated_prepare_promotes_ready_record_when_policy_now_requires_approval() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, _signer, _rpc) = prepared_fixture(NOW).await;
        let ready = persist_prepared_authorization(
            "policy-change",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist ready");
        assert_eq!(ready.status, AuthorizationStatus::Ready);

        let mut approvals = PendingApprovalStore::open(directory.path().join("approvals.toml"))
            .expect("approval store");
        let (prepared, _, _) =
            prepared_fixture_expiring(NOW + 10, NOW + MAX_CHALLENGE_LIFETIME_SECS).await;
        let promoted = persist_prepared_authorization(
            "policy-change",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::RequireApproval,
            "424242",
            NOW + 10,
            &state,
            Some(&mut approvals),
        )
        .expect("promote to approval");
        assert_eq!(promoted.authorization_id, ready.authorization_id);
        assert_eq!(promoted.expires_at_unix, ready.expires_at_unix);
        assert_eq!(
            promoted.prepared_artifact_hash,
            ready.prepared_artifact_hash
        );
        assert_eq!(promoted.status, AuthorizationStatus::ApprovalPending);
        assert!(promoted.approval_id.is_some());
        assert_eq!(approvals.len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn preview_and_approval_target_never_carry_query_values() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");

        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, _signer, _rpc) = prepared_fixture_for_resource(
            NOW,
            "https://merchant.example/checkout?order=42&customer=alice",
        )
        .await;
        let mut approvals = PendingApprovalStore::open(directory.path().join("approvals.toml"))
            .expect("approval store");
        let preview = persist_prepared_authorization(
            "query-redaction",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::RequireApproval,
            "424242",
            NOW,
            &state,
            Some(&mut approvals),
        )
        .expect("persist");
        assert_eq!(preview.target, "https://merchant.example/checkout");
        assert!(!preview.target.contains('?'));

        let debug = format!("{preview:?}");
        let serialized = serde_json::to_value(&preview).expect("preview JSON");
        let nonce = preview.approval_id.expect("approval required");
        assert!(debug.contains("approval_id: Some(\"[redacted]\")"));
        assert!(!debug.contains(&nonce));
        assert_eq!(serialized["approval_id"], nonce.as_str());
        let entry = approvals.get(&nonce).expect("pending entry");
        let summary = format!("{:?}", entry.kind);
        assert!(!summary.contains("order=42"), "approval kind leaks query");
        assert!(
            !summary.contains("alice"),
            "approval kind leaks query value"
        );
        // Replay binding still uses the full resource: an identical challenge
        // bound to a different query yields a different fingerprint.
        let (other, _signer, _rpc) = prepared_fixture_for_resource(
            NOW,
            "https://merchant.example/checkout?order=43&customer=alice",
        )
        .await;
        assert_ne!(
            crate::authorization_fingerprint(
                "query-redaction",
                TESTNET_PASSPHRASE,
                prepared.payer(),
                prepared.selected(),
            )
            .expect("fingerprint"),
            crate::authorization_fingerprint(
                "query-redaction",
                TESTNET_PASSPHRASE,
                other.payer(),
                other.selected(),
            )
            .expect("other fingerprint"),
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn status_derives_expiry_without_mutating_replay_state() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, _signer, _rpc) = prepared_fixture(NOW).await;
        let preview = persist_prepared_authorization(
            "expiry-status",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist ready");
        let view = authorization_status(
            &state,
            &preview.authorization_id,
            preview.expires_at_unix + 1,
        )
        .expect("status");
        assert_eq!(view.status, AuthorizationStatus::ExpiredUnresolved);
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("durable record")
                .status(),
            AuthorizationStatus::Ready
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn commit_is_one_shot_and_receipts_are_idempotent() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, signer, rpc) = prepared_fixture(NOW).await;
        let binding = AttestationBinding::new("default", "stellar:testnet");
        let path = directory.path().join("pending");
        let pending_store = crate::store::tests::test_store(path.clone(), [7; 32]);
        let mut approvals = PendingApprovalStore::open(directory.path().join("approvals.toml"))
            .expect("approval store");
        let mainnet = stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
        let error = persist_prepared_authorization(
            "default",
            mainnet,
            &prepared,
            ApprovalDisposition::RequireApproval,
            "424242",
            NOW,
            &pending_store,
            Some(&mut approvals),
        )
        .expect_err("mainnet preparation");
        assert_eq!(error.code(), "mpp.network_forbidden");
        assert!(!path.try_exists().expect("state file"));
        assert!(approvals.is_empty());

        let mut pending = AuthorizationRecord::new("default", TESTNET_PASSPHRASE, &prepared, NOW)
            .expect("record");
        pending
            .require_approval("approval_nonce_value12".to_owned(), NOW)
            .expect("pending");
        let pending = pending_store
            .insert_prepared(pending, NOW)
            .expect("persist");
        let error = commit_authorization(
            &pending_store,
            None,
            None,
            &binding,
            pending.authorization_id(),
            NOW + 1,
            mainnet,
            &signer,
            &rpc,
            |_, _, _| unreachable!("accounting on mainnet"),
            |_| unreachable!("delivery on mainnet"),
            |_| unreachable!("withheld row before claim"),
        )
        .await
        .expect_err("network before approval");
        assert_eq!(error.code(), "mpp.network_forbidden");
        let stored = pending_store
            .load(pending.authorization_id())
            .expect("stored");
        assert_eq!(json!(stored), json!(pending));

        let preview = persist_prepared_authorization(
            "default",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let mut withheld = Vec::new();
        let credential = commit_authorization(
            &state,
            None,
            None,
            &binding,
            &preview.authorization_id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, effects| {
                assert_eq!(effects.legs().len(), 1);
                Ok(())
            },
            |_authorized| Ok(()),
            |event| withheld.push(event.failure_stage),
        )
        .await
        .expect("commit");
        assert!(serde_json::to_vec(&credential).expect("JSON").len() > 100);
        assert!(withheld.is_empty());
        assert_eq!(rpc.call_count(), 2);
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("state")
                .status(),
            AuthorizationStatus::Authorized
        );

        let mismatched = parse_receipt(&ReceiptInput::Mcp {
            receipt: json!({
                "method": "stellar",
                "reference": "c".repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z",
                "challengeId": "another-challenge"
            }),
        })
        .expect("receipt");
        let mismatch = state
            .record_receipt(&preview.authorization_id, &mismatched, NOW + 2)
            .expect_err("challenge ID must correlate");
        assert_eq!(mismatch.code(), "mpp.receipt_conflict");

        let replay = commit_authorization(
            &state,
            None,
            None,
            &binding,
            &preview.authorization_id,
            NOW + 2,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| Ok(()),
            |_authorized| Ok(()),
            |_event| {},
        )
        .await
        .expect_err("credential must never be returned twice");
        assert_eq!(replay.code(), "mpp.authorization_replayed");
        assert_eq!(rpc.call_count(), 2);

        let first = parse_receipt(&ReceiptInput::Mcp {
            receipt: json!({
                "method": "stellar",
                "reference": "a".repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z"
            }),
        })
        .expect("receipt");
        state
            .record_receipt(&preview.authorization_id, &first, NOW + 3)
            .expect("first observation");
        state
            .record_receipt(&preview.authorization_id, &first, NOW + 4)
            .expect("identical replay");
        let conflicting = parse_receipt(&ReceiptInput::Mcp {
            receipt: json!({
                "method": "stellar",
                "reference": "b".repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z"
            }),
        })
        .expect("receipt");
        let error = state
            .record_receipt(&preview.authorization_id, &conflicting, NOW + 5)
            .expect_err("different receipt must conflict");
        assert_eq!(error.code(), "mpp.receipt_conflict");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn delivery_audit_failure_withholds_without_retrying_signature() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, signer, rpc) = prepared_fixture(NOW).await;
        let preview = persist_prepared_authorization(
            "audit-failure",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let mut events = Vec::new();
        let error = commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &preview.authorization_id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| Ok(()),
            |_authorized| Err(MppError::state_unavailable()),
            |event| {
                events.push((
                    event.failure_stage,
                    event.key_access_began,
                    event.policy_budget_consumed,
                ));
            },
        )
        .await
        .expect_err("audit failure must withhold");
        assert_eq!(error.code(), "mpp.state_unavailable");
        let reply = match CommitError::from_service(error, Some(sign_refused())) {
            CommitError::Wallet(wallet) => stellar_agent_core::Envelope::err(&wallet),
            CommitError::Mpp(error) => error.envelope(),
        }
        .error
        .expect("audit refusal");
        assert_eq!(reply.code, sign_refused().code());
        let details = reply.details.expect("signed request");
        let ledger = details["signature_expiration_ledger"]
            .as_u64()
            .expect("expiration ledger");
        assert!(
            reply
                .message
                .contains(&format!("expiration ledger {ledger}"))
        );
        assert!(details["envelope_hash"].is_string());
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("state")
                .status(),
            AuthorizationStatus::AuthorizedWithheld
        );
        assert_eq!(events, vec![("authorization_audit", true, true)]);
        assert_eq!(rpc.call_count(), 2);

        let replay = commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &preview.authorization_id,
            NOW + 2,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| Ok(()),
            |_authorized| Ok(()),
            |_event| {},
        )
        .await
        .expect_err("withheld authorization is terminal");
        assert_eq!(replay.code(), "mpp.authorization_replayed");
        assert_eq!(rpc.call_count(), 2);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn ambiguous_policy_accounting_fails_before_signing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(directory.path());
        let state = crate::store::tests::test_store(directory.path().join("mpp.state"), [7; 32]);
        let (prepared, signer, rpc) = prepared_fixture(NOW).await;
        let preview = persist_prepared_authorization(
            "policy-failure",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let stored = std::fs::read(directory.path().join("mpp.state")).expect("stored state");
        for (profile, code) in [
            (
                Profile::builder_mainnet("https://rpc.example.invalid", "svc", "acct", "n", "a"),
                "network.mainnet_write_forbidden",
            ),
            (
                Profile::builder_testnet("svc", "acct", "n", "a")
                    .protections(ProtectionSetting::MainnetEquivalent),
                "profile.protected_writes_unavailable",
            ),
        ] {
            let counted =
                stellar_agent_network::signing::test_doubles::CountingSigner::new([1; 32]);
            let error = commit_with_audit(
                &state,
                None,
                None,
                &AttestationBinding::new("default", "stellar:testnet"),
                &preview.authorization_id,
                NOW + 1,
                TESTNET_PASSPHRASE,
                &counted,
                &rpc,
                &NoopPolicyEngine,
                &ToolDescriptor::from_registration(&McpToolRegistration {
                    name: "stellar_mpp_charge_commit",
                    destructive_hint: true,
                    read_only_hint: false,
                    chain_id_required: false,
                    value_kind: ToolValueKind::MovesValue,
                }),
                &profile.with_noop_engine().build(),
                "policy-failure",
                BindingCheck::Enforce,
            )
            .await
            .expect_err("a protected profile must be refused");
            assert!(
                matches!(&error, CommitError::Wallet(refusal) if refusal.code() == code),
                "{error:?}"
            );
            assert_eq!(counted.key_accesses(), 0, "{code}");
            assert_eq!(
                std::fs::read(directory.path().join("mpp.state")).expect("stored state"),
                stored,
                "{code}"
            );
        }
        let mut event = None;
        commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &preview.authorization_id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| {
                Err(BeforeSignError::Accounting(MppError::state_unavailable()))
            },
            |_authorized| Ok(()),
            |withheld| {
                event = Some((
                    withheld.failure_stage,
                    withheld.key_access_began,
                    withheld.policy_budget_consumed,
                ));
            },
        )
        .await
        .expect_err("accounting ambiguity must fail closed");
        assert_eq!(rpc.call_count(), 1, "only prepare simulation is allowed");
        assert_eq!(event, Some(("policy_accounting", false, true)));
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("state")
                .status(),
            AuthorizationStatus::Indeterminate
        );
        assert_eq!(state.prune(NOW + 90 * 24 * 60 * 60).expect("prune"), 0);
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("indeterminate retained")
                .status(),
            AuthorizationStatus::Indeterminate
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn concurrent_claim_has_exactly_one_winner() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("mpp.state");
        let state = crate::store::tests::test_store(path.clone(), [7; 32]);
        let (prepared, _signer, _rpc) = prepared_fixture(NOW).await;
        let preview = persist_prepared_authorization(
            "concurrent",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let id = &preview.authorization_id;
        let checked = state.load(id).expect("ready");
        let pending = state
            .mark_approval_pending(id, "approval_nonce_value12".to_owned(), NOW + 1)
            .expect("policy now requires approval");
        let (other, _, _) =
            prepared_fixture_for_resource(NOW, "https://merchant.example/other").await;
        let mut different = AuthorizationRecord::new("concurrent", TESTNET_PASSPHRASE, &other, NOW)
            .expect("other record");
        different
            .require_approval(pending.approval_nonce().expect("nonce").to_owned(), NOW + 1)
            .expect("pending");
        let hash = prepared.artifact_hash();
        for (expected, artifact, at, code) in [
            (&checked, hash, NOW + 1, "mpp.state_unavailable"),
            (&different, hash, NOW + 1, "mpp.state_unavailable"),
            (&pending, &[0; 32], NOW + 1, "mpp.state_unavailable"),
            (
                &pending,
                hash,
                pending.expires_at(),
                "mpp.challenge_expired",
            ),
        ] {
            let error = state
                .claim(id, at, Some((expected, artifact)))
                .expect_err("claim must fail");
            assert_eq!(error.code(), code);
            if code == "mpp.state_unavailable" {
                assert_eq!(
                    error.message(),
                    "MPP authorization state changed during this update"
                );
            }
            assert_eq!(json!(state.load(id).expect("unchanged")), json!(pending));
        }
        state.mark_ready(id, NOW + 1).expect("ready");
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = crate::store::tests::test_store(path.clone(), [7; 32]);
            let id = preview.authorization_id.clone();
            let ready = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                ready.wait();
                store.claim_ready(&id, NOW + 1).is_ok()
            }));
        }
        let winners = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 1);
        assert_eq!(
            state
                .load(&preview.authorization_id)
                .expect("state")
                .status(),
            AuthorizationStatus::Authorizing
        );
    }

    /// A charge that the owner approves late: 240 of the 300 seconds have
    /// passed, and with them 48 ledgers. A failed read of the ledger books
    /// nothing and leaves the authorization usable; the commit after it signs
    /// an entry that is valid past the ledger of now.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_late_commit_signs_an_entry_valid_past_the_current_ledger() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, signer, mut rpc) = prepared_fixture_expiring(NOW, NOW + 300).await;
        let id = persist_prepared_authorization(
            "late-commit",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist")
        .authorization_id;
        let ledger_now = PREPARED_LEDGER + 48;
        let mut bookings = 0;
        let mut withheld = 0;
        for latest_ledger in [None, Some(ledger_now)] {
            rpc.latest_ledger = latest_ledger;
            let before = state.load(&id).expect("record").status();
            let result = commit_authorization(
                &state,
                None,
                None,
                &AttestationBinding::new("default", "stellar:testnet"),
                &id,
                NOW + 240,
                TESTNET_PASSPHRASE,
                &signer,
                &rpc,
                |_record, _prepared, _effects| {
                    bookings += 1;
                    Ok(())
                },
                |_authorized| Ok(()),
                |_event| withheld += 1,
            )
            .await;
            if latest_ledger.is_none() {
                assert_eq!(
                    result.expect_err("the ledger is unknown").code(),
                    "mpp.simulation_failed"
                );
                assert_eq!(state.load(&id).expect("record").status(), before);
                assert_eq!(bookings, 0, "a failed read books nothing");
            } else {
                let CredentialOutput::Http { authorization } =
                    result.expect("the authorization stays usable")
                else {
                    unreachable!("the fixture challenge is HTTP")
                };
                assert!(signed_expiration(&authorization) > ledger_now);
                assert_eq!(bookings, 1);
            }
        }
        assert_eq!(withheld, 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn policy_refusal_withholds_without_consuming_budget() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let (prepared, signer, rpc) = prepared_fixture(NOW).await;
        let preview = persist_prepared_authorization(
            "policy-refused",
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let mut row = None;
        let mut delivered = false;
        let error = commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &preview.authorization_id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            &signer,
            &rpc,
            |_record, _prepared, _effects| {
                Err(BeforeSignError::PolicyRefused(MppError::approval_invalid()))
            },
            |_authorized| {
                delivered = true;
                Ok(())
            },
            |withheld| {
                let entry =
                    stellar_agent_core::audit_log::AuditEntry::new_mpp_authorization_withheld(
                        "id",
                        "fingerprint",
                        withheld.failure_stage,
                        withheld.key_access_began,
                        withheld.policy_budget_consumed,
                        stellar_agent_core::audit_log::PolicyDecision::Deny(
                            withheld.failure_stage.to_owned(),
                        ),
                        "request",
                    );
                row = Some(serde_json::to_value(entry).expect("audit row"));
            },
        )
        .await
        .expect_err("policy refusal");
        assert_eq!(error.code(), "mpp.approval_invalid");
        assert!(!delivered, "refused authorization cannot reach delivery");
        let row = row.expect("withheld row");
        assert_eq!(row["kind"], "mpp_authorization_withheld");
        assert_eq!(row["failure_stage"], "policy_refusal");
        assert_eq!(row["policy_budget_consumed"], false);
        assert_eq!(row["key_access_began"], false);
        assert_eq!(rpc.call_count(), 1, "only prepare simulation is allowed");
        let record = state
            .load(&preview.authorization_id)
            .expect("refused record");
        assert_eq!(record.status(), AuthorizationStatus::Refused);
        assert!(!record.policy_accounted());
        assert!(!record.credential_constructed());
        assert_eq!(
            serde_json::to_value(record.status()).expect("status"),
            "refused"
        );
        assert!(
            state
                .claim_ready(&preview.authorization_id, NOW + 2)
                .is_err()
        );
        assert_eq!(state.prune(NOW + 90 * 24 * 60 * 60).expect("prune"), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn policy_refusal_persistence_failure_still_emits_one_withheld_row() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        for (stage, code, signed) in [
            (
                "policy_refusal_persist_failed",
                "mpp.approval_invalid",
                false,
            ),
            ("policy_accounting", "mpp.signing_failed", false),
            ("authorization_audit", "mpp.signing_failed", true),
            ("final_state", "mpp.state_unavailable", true),
        ] {
            let directory = TempDir::new().expect("tempdir");
            let state = store(&directory);
            let (prepared, signer, rpc) = prepared_fixture(NOW).await;
            let preview = persist_prepared_authorization(
                "refusal-persistence",
                TESTNET_PASSPHRASE,
                &prepared,
                ApprovalDisposition::Allow,
                "424242",
                NOW,
                &state,
                None,
            )
            .expect("persist");
            let held_lock = std::cell::RefCell::new(None);
            let hold_lock = || {
                let lock = std::fs::OpenOptions::new()
                    .write(true)
                    .open(directory.path().join("mpp.state.lock"))
                    .expect("existing state lock");
                lock.try_lock().expect("hold lock during persistence");
                *held_lock.borrow_mut() = Some(lock);
            };
            let mut rows = Vec::new();
            let (logs, capture) = stellar_agent_test_support::log_capture::WarningCapture::capture(
                Some("stellar_agent_mpp"),
            );
            let error = commit_authorization(
                &state,
                None,
                None,
                &stellar_agent_core::approval::AttestationBinding::new(
                    "default",
                    "stellar:testnet",
                ),
                &preview.authorization_id,
                NOW + 1,
                TESTNET_PASSPHRASE,
                &signer,
                &rpc,
                |_record, _prepared, _effects| {
                    let error = match stage {
                        "policy_refusal_persist_failed" => {
                            BeforeSignError::PolicyRefused(MppError::approval_invalid())
                        }
                        "policy_accounting" => {
                            BeforeSignError::Accounting(MppError::signing_failed())
                        }
                        _ => return Ok(()),
                    };
                    hold_lock();
                    Err(error)
                },
                |_authorized| {
                    hold_lock();
                    if stage == "final_state" {
                        Ok(())
                    } else {
                        Err(MppError::signing_failed())
                    }
                },
                |withheld| {
                    assert_eq!(withheld.record.authorization_id(), preview.authorization_id);
                    rows.push((
                        withheld.failure_stage,
                        withheld.key_access_began,
                        withheld.policy_budget_consumed,
                    ));
                },
            )
            .await
            .expect_err("the commit must fail");
            drop(capture);
            assert_eq!(error.code(), code, "{stage}: the first error is returned");
            let budget_consumed = stage != "policy_refusal_persist_failed";
            assert_eq!(rows, vec![(stage, signed, budget_consumed)]);
            let logged = logs.seen();
            assert_eq!(logged.len(), 1, "{stage}: {logged:?}");
            assert_eq!(logged[0]["failure_stage"], format!("{stage:?}"));
            assert_eq!(logged[0]["code"], "\"mpp.state_unavailable\"");
            assert_eq!(rpc.call_count(), if signed { 2 } else { 1 }, "{stage}");
            drop(held_lock);
            let record = state.load(&preview.authorization_id).expect("record");
            let claimed = if signed {
                AuthorizationStatus::DeliveryPending
            } else {
                AuthorizationStatus::Authorizing
            };
            assert_eq!(record.status(), claimed, "{stage}");
            assert_eq!(record.policy_accounted(), signed, "{stage}");
            assert_eq!(record.credential_constructed(), signed, "{stage}");
        }
    }

    /// A signer whose public key is the payer's and whose every signing call
    /// fails, so the error arises at the sign call itself.
    struct SignCallFails(stellar_agent_network::signing::SoftwareSigningKey);

    fn sign_refused() -> stellar_agent_core::error::WalletError {
        stellar_agent_core::error::WalletError::Internal(
            stellar_agent_core::error::InternalError::UnexpectedState {
                detail: "test: the sign call fails".to_owned(),
            },
        )
    }

    #[async_trait::async_trait]
    impl Signer for SignCallFails {
        async fn sign_tx_payload(
            &self,
            _payload: &stellar_agent_network::signing::TxSigningPayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(sign_refused())
        }

        async fn sign_auth_digest(
            &self,
            _digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(sign_refused())
        }

        async fn sign_soroban_address_auth_payload(
            &self,
            _payload: &stellar_agent_network::signing::SorobanAuthPayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(sign_refused())
        }

        async fn sign_message(
            &self,
            _payload: &stellar_agent_network::signing::MessagePayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(sign_refused())
        }

        async fn sign_webauthn_assertion(
            &self,
            _auth_digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
            _credential_id: &[u8],
        ) -> Result<
            stellar_agent_network::signing::WebAuthnAssertion,
            stellar_agent_core::error::WalletError,
        > {
            Err(sign_refused())
        }

        async fn public_key(
            &self,
        ) -> Result<stellar_strkey::ed25519::PublicKey, stellar_agent_core::error::WalletError>
        {
            self.0.public_key().await
        }
    }

    /// An RPC that answers the unsigned simulate and fails the signed
    /// re-simulation, after the request was made.
    struct ResimulationFails {
        inner: crate::sponsored::tests::DeterministicRpc,
        signed_requests: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::SponsoredRpc for ResimulationFails {
        async fn simulate(
            &self,
            envelope: &stellar_xdr::TransactionEnvelope,
        ) -> Result<stellar_rpc_client::SimulateTransactionResponse, MppError> {
            let signed = match envelope {
                stellar_xdr::TransactionEnvelope::Tx(transaction) => {
                    transaction.tx.operations.iter().any(|operation| {
                        matches!(
                            &operation.body,
                            stellar_xdr::OperationBody::InvokeHostFunction(host)
                                if !host.auth.is_empty()
                        )
                    })
                }
                _ => false,
            };
            if signed {
                self.signed_requests
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Err(MppError::new(
                    crate::MppErrorCode::SimulationFailed,
                    "test: the signed re-simulation fails in transport",
                ));
            }
            self.inner.simulate(envelope).await
        }

        async fn latest_ledger(&self) -> Result<u32, MppError> {
            self.inner.latest_ledger().await
        }
    }

    /// Commits one prepared charge with `signer` and `rpc`, returning the
    /// withheld events, the record status, and the error.
    async fn commit_with(
        label: &str,
        signer: &(dyn Signer + Send + Sync),
        rpc: &(dyn crate::SponsoredRpc + Send + Sync),
        prepared: PreparedSponsoredCharge,
    ) -> (
        Vec<(&'static str, bool, bool)>,
        AuthorizationStatus,
        MppError,
    ) {
        let directory = TempDir::new().expect("tempdir");
        let state = store(&directory);
        let preview = persist_prepared_authorization(
            label,
            TESTNET_PASSPHRASE,
            &prepared,
            ApprovalDisposition::Allow,
            "424242",
            NOW,
            &state,
            None,
        )
        .expect("persist");
        let mut events = Vec::new();
        let error = commit_authorization(
            &state,
            None,
            None,
            &stellar_agent_core::approval::AttestationBinding::new("default", "stellar:testnet"),
            &preview.authorization_id,
            NOW + 1,
            TESTNET_PASSPHRASE,
            signer,
            rpc,
            |_record, _prepared, _effects| Ok(()),
            |_authorized| Ok(()),
            |event| {
                events.push((
                    event.failure_stage,
                    event.key_access_began,
                    event.policy_budget_consumed,
                ));
            },
        )
        .await
        .expect_err("the commit must fail");
        let status = state
            .load(&preview.authorization_id)
            .expect("record")
            .status();
        (events, status, error)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn an_error_before_the_sign_call_is_pre_signing_with_no_key_access() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (prepared, _payer_signer, rpc) = prepared_fixture(NOW).await;
        // A signer for another account: the payer check refuses before the
        // sign call, and nothing is sent.
        let other = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([2; 32]);
        let (events, status, error) = commit_with("pre-signing", &other, &rpc, prepared).await;
        assert_eq!(error.code(), "mpp.signing_failed");
        assert_eq!(events, vec![("pre_signing", false, true)]);
        assert_eq!(rpc.call_count(), 1, "only preparation used the RPC");
        assert_eq!(
            status,
            AuthorizationStatus::Indeterminate,
            "every stage marks the record indeterminate"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn an_error_at_the_sign_call_is_signing_and_sends_nothing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (prepared, payer_signer, rpc) = prepared_fixture(NOW).await;
        let signer = SignCallFails(payer_signer);
        let (events, status, error) = commit_with("signing", &signer, &rpc, prepared).await;
        assert_eq!(error.code(), "mpp.signing_failed");
        assert_eq!(events, vec![("signing", true, true)]);
        assert_eq!(rpc.call_count(), 1, "the signed entry was never sent");
        assert_eq!(status, AuthorizationStatus::Indeterminate);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn an_error_at_the_send_is_resimulation() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (prepared, signer, rpc) = prepared_fixture(NOW).await;
        let rpc = ResimulationFails {
            inner: rpc,
            signed_requests: std::sync::atomic::AtomicUsize::new(0),
        };
        let (events, status, error) = commit_with("resimulation", &signer, &rpc, prepared).await;
        let reply = error.envelope().error.expect("charge failure");
        let details = reply.details.expect("signed request");
        let ledger = details["signature_expiration_ledger"]
            .as_u64()
            .expect("expiration ledger");
        assert!(
            reply
                .message
                .contains(&format!("expiration ledger {ledger}"))
        );
        assert_eq!(error.code(), "mpp.simulation_failed");
        assert_eq!(events, vec![("resimulation", true, true)]);
        assert_eq!(
            rpc.signed_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the signed entry was sent once"
        );
        assert_eq!(status, AuthorizationStatus::Indeterminate);
    }
}
