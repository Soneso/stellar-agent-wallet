//! Wallet-owned approval spine: storage and cryptographic substrate.
//!
//! Provides the `stellar-agent approve --id <nonce> --profile <name>` CLI half and the MCP
//! commit-path verifier. Pending records carry a kinded payload defined by
//! [`ApprovalKind`](crate::approval::ApprovalKind).
//!
//! # Security posture
//!
//! Three properties:
//!
//! 1. **Keyring-holder attestation, NOT user-attestation.** The attestation
//!    key lives in the platform keyring (macOS Keychain / Linux Secret Service).
//!    Approving `stellar-agent approve --id <nonce> --profile <name>` proves that the keyring
//!    holder (the wallet owner) ran the approve command, not that a
//!    human clicked "yes" in the agent UI.  The UI rendering at step 3 of
//!    the flow is agent-controlled; the wallet-controlled rendering at step 4
//!    (`stellar-agent approve`) is the binding attestation.
//!
//! 2. **Cross-account-on-host non-replay.** The HMAC input binds
//!    `process_uid_for_attestation()` (numeric UID on Unix).  An attestation
//!    blob minted by user 1000 cannot be replayed by user 2000, even on the
//!    same host.
//!
//! 3. **No multi-process isolation.** The pending-approvals store is a TOML
//!    file on disk.  An attacker with write access to that file can remove
//!    entries (forcing re-approval), but cannot forge an attestation blob
//!    because the HMAC key lives only in the keyring.
//!
//! # Indistinguishability boundary
//!
//! This internal layer DOES distinguish `Expired`, `NotFound`, and
//! `AlreadyAttested`.  The MCP `_commit` boundary collapses all three to the
//! single wire code `policy.approval_required` (indistinguishability
//! invariant).  Internal `tracing::debug!` distinguishes for operator
//! forensics.
//!
//! # File lock discipline
//!
//! [`PendingApprovalStore::open`] acquires an exclusive advisory lock on a
//! sidecar `<profile>.toml.lock` file via [`std::fs::File::try_lock`] (stable
//! Rust 1.89).  The lock is held for the lifetime of the store and released on
//! `Drop`.  A second opener on the same path returns
//! [`ApprovalError::WriterLocked`] immediately.
//!
//! # Integration consumers
//!
//! - **CLI** `stellar-agent approve --id <nonce> --profile <name>`: loads the store, renders
//!   the wallet-controlled summary, and records consent through
//!   [`attest::attest_and_persist_with_row`](crate::approval::attest::attest_and_persist_with_row).
//!   A standard profile takes a y/n
//!   answer or `--yes`; a protected profile runs the presence ceremony with no
//!   prompt.
//! - **Standard testnet MCP `_commit` verifier**: calls [`verify_attestation`]
//!   for a version 4 scope with the attestation recorded in the entry. Other
//!   scopes, including retained protected consent, refuse with
//!   `policy.approval_required`. The commit of a rule proposal instead verifies
//!   the attestation that its caller presents.
//! - **Protected consent**: [`presence`](crate::approval::presence) issues a WebAuthn challenge for a
//!   pending entry and verifies the assertion against the credential keys of
//!   the owner-signed protected policy. The attester records a version 5
//!   attestation on an envelope-text record and a version 6 attestation on
//!   an intent-digest record, each bound to the retained receipt.
//! - **Protected proof**: [`witness::verify_approval`](crate::approval::witness::verify_approval)
//!   accepts only a version 5 attestation, and
//!   [`witness::verify_intent_approval`](crate::approval::witness::verify_intent_approval)
//!   only a version 6 attestation, each with a passkey approver.
//!   Each loads the record and the key itself, reads the current signed
//!   policy through [`presence_policy`](crate::approval::presence_policy), and verifies the stored assertion
//!   again under it.
//! - **Bridge POST handler**: calls
//!   [`PendingApprovalStore::record_passkey_assertion`] after verifying the
//!   WebAuthn assertion from the browser ceremony.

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
    load_and_validate_entry, load_attestation_key, reload_shown_entry, store_busy_or,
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

/// Checks that displayed approval terms agree with their authorization binding.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` when a stored binding disagrees,
/// when an x402 invocation has no readable terms ([`x402_entry_terms`]), or
/// when a `sign-payment` request destination is not a canonical G, M, or
/// C address. A payment summary destination is not read here: a payment's
/// consent terms come from its envelope, and approval and use check the
/// stored summary through [`verify_stored_destination`].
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

/// The payee, the amount and the token contract of a stored x402 entry,
/// decoded from the invocation its approval binds.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` when `root_invocation_xdr` does not
/// decode or is no token transfer ([`store::x402_transfer_terms`]).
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

/// Checks the stored payment destination before a use reads it.
///
/// A stored payment summary must name a canonical G account or M address,
/// or a canonical C contract when it records a contract payment context. A
/// `sign-payment` request must name a canonical G, M, or C address.
/// Every other kind passes.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` for any other stored destination.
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
