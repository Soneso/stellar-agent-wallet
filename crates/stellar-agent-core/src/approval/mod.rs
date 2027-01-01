//! Approvals: how the wallet queues an action, records the operator's consent,
//! and proves that consent to the code that signs.
//!
//! # Flow
//!
//! 1. A tool or a command queues a [`PendingApproval`] in the profile's
//!    [`PendingApprovalStore`].
//! 2. An approval surface shows the terms decoded from the entry. The agent
//!    controls its own user interface, so only what the wallet shows here
//!    counts.
//! 3. [`attest`](crate::approval::attest) records the consent as an HMAC
//!    attestation over the entry. A protected profile also needs a passkey
//!    assertion, which [`presence`](crate::approval::presence) verifies.
//! 4. The committing code verifies the consent. A standard profile verifies a
//!    version 4 attestation with [`verify_attestation`]. A protected profile
//!    takes an [`ApprovalWitness`](crate::approval::witness::ApprovalWitness)
//!    and refuses version 4. The MCP commit reads the attestation from the
//!    entry; only a rule proposal commit takes it from its caller.
//!
//! Passkey ceremonies of smart accounts use the same store. The bridge records
//! their result with [`PendingApprovalStore::record_passkey_assertion`] or
//! [`PendingApprovalStore::record_passkey_registration`].
//!
//! # What an attestation proves
//!
//! - A standard attestation proves that a process with access to the
//!   attestation key approved the entry. It does not prove that a person did.
//! - A protected attestation also binds a passkey receipt. It proves user
//!   presence and verification under a credential the owner-signed policy
//!   lists.
//! - The attestation binds the process user recorded in the entry, so an edited
//!   user refuses. The MCP commit does not compare that user with its own.
//! - The key is only in the keyring. A process that can write the pending file
//!   can remove or edit an entry, but cannot attest one.
//! - Rotating the attestation key invalidates the attested entries. An entry
//!   that is not yet attested can still be approved under the new key.
//!
//! # Refusals
//!
//! This module returns distinct errors for an absent, expired or decided entry.
//! The MCP commit falls back to `policy.approval_required`. A spent, rejected or
//! revoked approval, an undelivered consent and an inconsistent entry can have
//! their own codes.

pub mod assertion_input;
pub mod attest;
pub mod attestation;
mod context;
mod durable_write;
pub mod error;
#[cfg(any(test, feature = "test-helpers"))]
pub mod fixtures;
pub mod inspection;
pub mod intent;
pub mod mpp;
pub mod operator_credentials;
pub mod presence;
pub mod presence_policy;
#[cfg(any(test, feature = "test-helpers"))]
pub mod protected_fixtures;
pub mod publication;
pub mod registration_input;
pub mod remote_authorization;
pub mod retry;
pub mod rule_proposal;
pub mod spent;
pub mod store;
pub mod subject;
pub mod toolset_grant;
pub mod user_id;
pub mod view;
pub mod webauthn;
pub mod webauthn_registration;
pub mod witness;

pub use assertion_input::AssertionInput;
pub use attest::{
    ConsentAudit, ConsentAuthorization, OperatorRowSink, OperatorRowSinkSource,
    PreparedConsentAudit, Surface, ToolsetGrantRequest, attest_and_persist,
    attest_protected_confirmation, check_shown_terms, classic_entry_summary, decode_sha256_hex,
    load_and_validate_entry, load_attestation_key, load_open_entry, reload_shown_entry,
    store_busy_or,
};
pub use attestation::AttestationBinding;
pub use attestation::{
    ATTESTATION_VERSION, ATTESTATION_VERSION_V2, AttestationScope, AttestedApprover,
    AttestedLifetime, PENDING_ATTESTATION_VERSION, PROTECTED_ATTESTATION_VERSION,
    PROTECTED_INTENT_ATTESTATION_VERSION, TOOLSET_GATE_DOMAIN_TAG,
    TRUSTLINE_CLAWBACK_OPT_IN_DOMAIN_TAG, compute_attestation, compute_attestation_v4,
    compute_attestation_v5, compute_attestation_v6, compute_toolset_gate_digest,
    compute_trustline_clawback_opt_in_digest, envelope_sha256, protected_attestation_version,
    verify_attestation, verify_toolset_gate_attestation,
};
pub use context::{APPROVED_MESSAGE, ApprovalContext, approve_hint};
pub use error::ApprovalError;
pub use intent::{
    CLASSIC_INTENT_DIGEST_LABEL, ClassicIntent, IntentAsset, IntentBase, IntentDigest, IntentError,
    IntentPayload, MemoFact,
};
pub use operator_credentials::{
    OperatorApprovalCredential, OperatorApprovalCredentialStore, OperatorCredentialSource,
    default_operator_approval_credentials_path,
};
pub use presence::{
    ApprovalCredentialError, INTENT_CHALLENGE_DOMAIN, ListenerIdentity, PRESENCE_RP_ID,
    PendingPresence, PresenceApprovalCredential, PresenceAssertionWire, PresenceListener,
    PresenceOptions, PresenceReceipt, VerifiedPresence, approval_view_digest,
    approval_view_subject, issue_intent_presence, issue_presence, presence_consent_subject,
    presence_consent_view_digest, presence_intent_consent_view_digest, presence_origin,
    verify_presence,
};
pub use presence_policy::{CurrentPresencePolicy, PresenceApprovalAuthority};
pub use publication::{
    CONSENT_PUBLICATION_DOMAIN, ConsentPublicationV1, VerifiedConsentPublication,
    verify_consent_publication,
};
pub use registration_input::RegistrationInput;
pub use remote_authorization::{RemoteApprovalAuthority, RemoteApprovalAuthorization};
pub use retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry};
pub use rule_proposal::{
    CONTEXT_RULE_PROPOSAL_SNAPSHOT_VERSION, ContextRuleProposalSnapshot,
    DecodedSpendingLimitParams, RuleProposalContextType, RuleProposalPolicy, RuleProposalSigner,
    RuleProposalSignerKind, rule_proposal_digest, try_decode_spending_limit_params,
    verify_rule_proposal_entry_terms,
};
#[cfg(any(test, feature = "test-helpers"))]
pub use spent::InMemoryRuleApprovalSpentStore;
pub use spent::{
    MAX_SPENT_RULE_APPROVALS, RuleApprovalSpentStore, SpentSet, SpentSetError,
    approval_nonce_spent_marker, rule_approval_spent_marker,
};
pub use store::{
    ApprovalKind, ConsumedOutcome, DEFAULT_TTL_MS, EXPECTED_NONCE_LEN,
    PROTECTED_POLICY_AUTHORITY_TTL_SECONDS, PendingApproval, PendingApprovalStore,
    RuleProposalGateError, generate_csrf_token, governing_ttl_ms,
};
pub use toolset_grant::{
    GrantQuery, TOOLSET_GRANT_DEFAULT_TTL_MS, ToolsetGrant, ToolsetGrantStore,
    build_attested_grant, default_toolset_grants_path,
};
pub use user_id::{ApproverIdentity, VerifiedPasskeyAssertion, process_uid_for_attestation};
pub use view::{ApprovalSummaryView, IntentPayloadView, IntentView, PendingApprovalView};

/// Checks that the terms an entry displays agree with what it authorizes.
/// Entries without such a binding pass.
///
/// A payment's stored destination is not read here: its consent terms come from
/// the envelope, and [`verify_stored_destination`] checks the stored text.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` when an x402 invocation has no
/// readable terms, or a charge, rule proposal or toolset request disagrees with
/// its binding.
pub fn verify_entry_terms(kind: &ApprovalKind) -> Result<(), crate::error::WalletError> {
    if let ApprovalKind::X402Payment {
        root_invocation_xdr,
        ..
    } = kind
    {
        x402_entry_terms(root_invocation_xdr)?;
    }
    mpp::verify_mpp_entry_terms(kind)?;
    verify_rule_proposal_entry_terms(kind)?;
    toolset_grant::verify_toolset_gate_entry_terms(kind)
}

/// Decodes the payee, amount and token of a stored x402 invocation.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` when the invocation does not decode or
/// is no token transfer ([`store::x402_transfer_terms`]).
pub fn x402_entry_terms(
    root_invocation_xdr: &str,
) -> Result<store::X402TransferTerms, crate::error::WalletError> {
    use stellar_xdr::ReadXdr as _;
    stellar_xdr::SorobanAuthorizedInvocation::from_xdr_base64(
        root_invocation_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(root_invocation_xdr.len()),
    )
    .ok()
    .as_ref()
    .and_then(store::x402_transfer_terms)
    .ok_or_else(|| inconsistent("its invocation is not a readable token transfer"))
}

/// Checks that a stored destination has its canonical form. Call it before a
/// use reads the destination.
///
/// A payment names a G or M address, a contract payment a C address, and a
/// `sign-payment` request any of the three. Entries of other kinds pass. The
/// destination is not compared with the envelope.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` for any other text.
pub fn verify_stored_destination(kind: &ApprovalKind) -> Result<(), crate::error::WalletError> {
    if store::holds_refused_destination(kind) {
        return Err(inconsistent(
            "its payment destination is not the canonical form its record admits",
        ));
    }
    Ok(())
}

fn inconsistent(reason: &str) -> crate::error::WalletError {
    crate::error::WalletError::Approval(crate::error::ApprovalFailure::EntryInconsistent {
        detail: format!("this pending approval cannot be approved: {reason}"),
    })
}
