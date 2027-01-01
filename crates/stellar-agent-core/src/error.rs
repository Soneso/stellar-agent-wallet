//! The error type of the wallet and its stable codes.
//!
//! The library crates, the CLI and the MCP server report failures as a
//! [`WalletError`]. The errors of a store, a policy or a smart account map to
//! it. [`DefiAdapterError`] is separate: the CLI and the MCP server give it a
//! code.
//!
//! # Codes
//!
//! Branch on [`WalletError::code`]. The message is for a person and can change.
//!
//! A code is public API. Renaming or removing one needs an entry in
//! `CHANGELOG.md` with a migration note; a new code does not break a caller.
//! Deprecating one needs an entry that names the code, its replacement and the
//! version that removes it. The code then stays for at least one minor version.
//!
//! # What an error may show
//!
//! An error never carries a key, a seed, a mnemonic or signature bytes. It
//! names a rejected argument, field, position or check, not the rejected value,
//! because the value can be a secret in the wrong place. The rule covers
//! `Display`, `Debug` and each source in the chain. A variant that shows part of
//! an input says so.
//!
//! A message shows an account ID in full, because an operator needs it to
//! check the failure. A caller that logs the error must first shorten the ID to
//! its first five and last five characters. `LedgerError::TrustlineMissing` and
//! `LedgerError::DestinationInvalid` already hold the short form when the network
//! refused a sent payment. Balance checks and `LedgerError::PaymentUnderfunded`
//! name the issuer in full.
//! The messages of `DefiAdapterError` already hold shortened addresses.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit_log::{AUDIT_RECOVERY_GUIDE, AUDIT_WRITER_LOCKED};
use crate::profile::name::{
    ENROLL_SIGNER_OPTIONS, REPAIR_SIGNER_OPTIONS, bind_signer_command, enroll_signer_command,
    shell_word,
};

/// The file operation behind a [`WalletError::Io`].
///
/// A closed set, so that a caller cannot pass a mistyped code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IoSource {
    /// Reading the multicall registry in the networks file.
    MulticallRegistryLoad,
    /// Writing the multicall registry in the networks file.
    MulticallRegistrySave,
    /// Opening the audit log of a profile, or a profile load whose code the caller
    /// does not preserve.
    AuditWriterSetup,
    /// Writing or removing the halt marker.
    HaltMarker,
    /// Save of a profile file, by every command that reports it with
    /// [`ProfileSaveError::to_wallet_error`](crate::profile::loader::ProfileSaveError::to_wallet_error).
    ProfileSave,
}

impl IoSource {
    /// Returns the stable wire code.
    #[must_use]
    pub const fn wire_code(self) -> &'static str {
        match self {
            Self::MulticallRegistryLoad => "io.multicall_registry_load",
            Self::MulticallRegistrySave => "io.multicall_registry_save",
            Self::AuditWriterSetup => "io.audit_writer_setup",
            Self::HaltMarker => "io.halt_marker",
            Self::ProfileSave => "io.profile_save",
        }
    }

    /// Returns the name that the message shows.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MulticallRegistryLoad => "multicall registry load",
            Self::MulticallRegistrySave => "multicall registry save",
            Self::AuditWriterSetup => "audit writer setup",
            Self::HaltMarker => "halt marker",
            Self::ProfileSave => "profile save",
        }
    }
}

/// An error that the CLI and the MCP server can report.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::error::{WalletError, ValidationError};
///
/// let err = WalletError::Validation(ValidationError::MemoRequired {
///     destination: "GABC...XYZ".to_owned(),
/// });
/// assert_eq!(err.code(), "validation.memo_required");
/// assert!(err.message().contains("GABC...XYZ"));
/// ```
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WalletError {
    /// A failure after a signed object left the wallet, or may have left it.
    ///
    /// The object can still take effect, so the caller must not repeat the
    /// operation at once. Code, category and text come from the inner error.
    #[error("{}. {}", .0.signed_request_message(), signed_retry(.1.ledger))]
    AfterSignedRequest(Box<Self>, SignedRequest),

    /// An input or the state of the wallet does not permit the operation.
    #[error(transparent)]
    Validation(#[from] ValidationError),

    /// A request to an endpoint failed, or its answer cannot be trusted.
    #[error(transparent)]
    Network(#[from] NetworkError),

    /// An operator approval cannot be given, stored or used.
    #[error(transparent)]
    Approval(#[from] ApprovalFailure),

    /// A signer or a keyring entry cannot be used.
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// A hardware wallet or a stored wallet value is in an unusable state.
    #[error(transparent)]
    WalletState(#[from] WalletStateError),

    /// XDR or an answer of the network does not have the expected form.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// The ledger refuses the operation, for example for a low balance.
    #[error(transparent)]
    Ledger(#[from] LedgerError),

    /// A transaction was refused, not confirmed or not recorded.
    #[error(transparent)]
    Submission(#[from] SubmissionError),

    /// A state that no other variant describes.
    #[error(transparent)]
    Internal(#[from] InternalError),

    /// A file operation failed.
    #[error("io ({}): {message}", source_kind.label())]
    Io {
        /// The operation, which decides the code.
        source_kind: IoSource,
        /// A diagnostic without a home path or a secret.
        message: Cow<'static, str>,
    },

    /// An operation on a smart account failed.
    ///
    /// It holds a code and a text instead of the original error, because this crate
    /// cannot depend on `stellar-agent-smart-account`.
    #[error("smart-account operation failed ({wire_code}): {message}")]
    SmartAccount {
        /// The stable code, such as `sa.deployment_failed`.
        wire_code: &'static str,
        /// The text of the failure. Redact it before display.
        message: String,
    },

    /// The policy of the operator refuses the operation.
    ///
    /// The write of a spending reservation returns it. That write repeats the
    /// comparison of the policy gate under its own lock, because another process
    /// can have used the window since. The code is the one the gate gives for the
    /// same reason.
    ///
    /// `Display` shows [`DenyReason::explanation`](crate::policy::DenyReason::explanation).
    /// It escapes text from outside the wallet and shortens addresses, except in
    /// a limit and in a diagnosis, which show them in full.
    #[error("this operation was denied by operator policy: {}", reason.explanation())]
    PolicyDenied {
        /// The refusal of the criterion.
        reason: Box<crate::policy::DenyReason>,
    },
}

/// The group of a [`WalletError`], for a caller that does not need the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// See [`WalletError::Validation`].
    Validation,
    /// See [`WalletError::Network`].
    Network,
    /// See [`WalletError::Approval`].
    Approval,
    /// See [`WalletError::Auth`].
    Auth,
    /// See [`WalletError::WalletState`].
    WalletState,
    /// See [`WalletError::Protocol`].
    Protocol,
    /// See [`WalletError::Ledger`].
    Ledger,
    /// See [`WalletError::Submission`].
    Submission,
    /// See [`WalletError::Internal`].
    Internal,
    /// See [`WalletError::Io`].
    Io,
    /// See [`WalletError::SmartAccount`].
    SmartAccount,
    /// See [`WalletError::PolicyDenied`].
    Policy,
}

impl WalletError {
    /// Returns the stable code, such as `network.rpc_timeout`.
    ///
    /// The part before the first dot is a namespace. It can differ from
    /// [`Self::category`], for example `audit.*` codes of a validation error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::AfterSignedRequest(error, _) => error.code(),
            Self::Validation(e) => e.code(),
            Self::Network(e) => e.code(),
            Self::Approval(e) => e.code(),
            Self::Auth(e) => e.code(),
            Self::WalletState(e) => e.code(),
            Self::Protocol(e) => e.code(),
            Self::Ledger(e) => e.code(),
            Self::Submission(e) => e.code(),
            Self::Internal(e) => e.code(),
            Self::Io { source_kind, .. } => source_kind.wire_code(),
            Self::SmartAccount { wire_code, .. } => wire_code,
            Self::PolicyDenied { reason } => reason.wire_code(),
        }
    }

    /// Returns the group of this error.
    #[must_use]
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::AfterSignedRequest(error, _) => error.category(),
            Self::Validation(_) => ErrorCategory::Validation,
            Self::Network(_) => ErrorCategory::Network,
            Self::Approval(_) => ErrorCategory::Approval,
            Self::Auth(_) => ErrorCategory::Auth,
            Self::WalletState(_) => ErrorCategory::WalletState,
            Self::Protocol(_) => ErrorCategory::Protocol,
            Self::Ledger(_) => ErrorCategory::Ledger,
            Self::Submission(_) => ErrorCategory::Submission,
            Self::Internal(_) => ErrorCategory::Internal,
            Self::Io { .. } => ErrorCategory::Io,
            Self::SmartAccount { .. } => ErrorCategory::SmartAccount,
            Self::PolicyDenied { .. } => ErrorCategory::Policy,
        }
    }

    /// Returns the failure itself, without the signed-request wrapper.
    ///
    /// Match on this value. A match on `self` misses a wrapped failure.
    #[must_use]
    pub fn inner(&self) -> &Self {
        match self {
            Self::AfterSignedRequest(error, _) => error,
            _ => self,
        }
    }

    /// Returns what identifies a signed object that may have left the wallet
    /// before the failure. It does not prove that an endpoint received the object.
    #[must_use]
    pub fn signed_request(&self) -> Option<&SignedRequest> {
        match self {
            Self::AfterSignedRequest(_, request) => Some(request),
            _ => None,
        }
    }

    /// Marks this failure as one after a signed request.
    ///
    /// `ledger` is the last ledger at which the object can take effect, when it
    /// is known. An error that is already marked stays as it is, so the first
    /// signed request keeps its retry advice.
    #[must_use]
    pub fn after_signed_request(self, ledger: Option<u32>) -> Self {
        match self {
            Self::AfterSignedRequest(..) => self,
            _ => Self::AfterSignedRequest(
                Box::new(self),
                SignedRequest {
                    ledger,
                    tx_hash: None,
                    envelope_hash: None,
                },
            ),
        }
    }

    /// Returns the failure text without the retry advice of its own variant.
    ///
    /// The wrapper adds the advice for a signed object, which would contradict
    /// the advice of a failure before the send.
    #[must_use]
    pub fn signed_request_message(&self) -> String {
        match self.inner() {
            Self::Network(NetworkError::WitnessDivergence {
                entry,
                field,
                sequence_delta,
            }) => witness_disagreement(*entry, *field, *sequence_delta),
            Self::Network(NetworkError::IntentDivergence) => INTENT_DIVERGENCE.into(),
            Self::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::EnvelopeMismatch { part },
            }) => envelope_mismatch(part),
            Self::Network(NetworkError::ProtectedAuthorizationRefused) => {
                "the protected write was refused".into()
            }
            Self::Network(NetworkError::PreSendTimeout { read, budget_secs }) => {
                format!("the {read} did not answer within the pre-send budget of {budget_secs} s")
            }
            Self::Submission(SubmissionError::SequenceNumberStale) => SEQUENCE_NUMBER_STALE.into(),
            Self::Submission(SubmissionError::RecordUnavailable { detail }) => {
                format!("the submission could not be durably recorded: {detail}")
            }
            Self::Submission(SubmissionError::ReceiptStoreUnreadable { detail }) => {
                format!("the submission receipt store could not be read: {detail}")
            }
            other => other.to_string(),
        }
    }

    /// Returns the text for a person, the same as `Display`.
    #[must_use]
    pub fn message(&self) -> String {
        self.to_string()
    }
}

/// Why an operator approval cannot be given, stored or used.
///
/// A `detail` is a diagnostic without secrets, written by the caller. One
/// variant can therefore have different texts.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApprovalFailure {
    /// The store retains no approval with the requested ID.
    #[error("No retained approval has this approval ID.")]
    Unknown,
    /// The pending approval does not exist.
    #[error("{detail}")]
    NotFound {
        /// The diagnostic.
        detail: String,
    },
    /// The durable approval has been revoked.
    #[error("{detail}")]
    Revoked {
        /// The diagnostic.
        detail: String,
    },
    /// The pending approval has expired.
    #[error("{detail}")]
    Expired {
        /// The diagnostic.
        detail: String,
    },
    /// The pending approval already carries an attestation.
    #[error("{detail}")]
    AlreadyAttested {
        /// The diagnostic.
        detail: String,
    },
    /// The approver is another local user, or a passkey that this approval does
    /// not permit.
    #[error("{detail}")]
    UserMismatch {
        /// The diagnostic.
        detail: String,
    },
    /// The system clock cannot supply an approval timestamp.
    #[error("{detail}")]
    ClockError {
        /// The diagnostic.
        detail: String,
    },
    /// A stored approval digest is not lowercase SHA-256 hex.
    #[error("{detail}")]
    Sha256HexError {
        /// The diagnostic.
        detail: String,
    },
    /// The attestation key is not valid base64.
    #[error("{detail}")]
    KeyDecodeFailed {
        /// The diagnostic.
        detail: String,
    },
    /// The attestation key has an invalid length.
    #[error("{detail}")]
    KeyLengthError {
        /// The diagnostic.
        detail: String,
    },
    /// The approval, or a proof for it, does not fit the profile, network or
    /// operation at hand.
    #[error("{detail}")]
    BindingMismatch {
        /// The diagnostic.
        detail: String,
    },
    /// The approval grant cannot be persisted.
    #[error("{detail}")]
    GrantPersist {
        /// The diagnostic.
        detail: String,
    },
    /// The pending approval kind cannot be attested on this path.
    #[error("{detail}")]
    WrongKind {
        /// The diagnostic.
        detail: String,
    },
    /// The operator has rejected this approval.
    #[error("{detail}")]
    Rejected {
        /// The diagnostic.
        detail: String,
    },
    /// The approval has already been consumed.
    #[error("{detail}")]
    Consumed {
        /// The diagnostic.
        detail: String,
    },
    /// The attestation cannot be recorded.
    #[error("{detail}")]
    RecordFailed {
        /// The diagnostic.
        detail: String,
    },
    /// The operating system did not give the identity of the current user.
    #[error("{detail}")]
    UidUnavailable {
        /// The diagnostic.
        detail: String,
    },
    /// The operator declined at the prompt.
    #[error("{detail}")]
    Denied {
        /// The diagnostic.
        detail: String,
    },
    /// The approval store directory cannot be resolved.
    #[error("{detail}")]
    StoreDirError {
        /// The diagnostic.
        detail: String,
    },
    /// The approval store permissions are invalid.
    #[error("{detail}")]
    PermissionDenied {
        /// The diagnostic.
        detail: String,
    },
    /// The approval nonce has an invalid length.
    #[error("{detail}")]
    InvalidNonceLength {
        /// The diagnostic.
        detail: String,
    },
    /// Another writer holds the approval store lock.
    #[error("{detail}")]
    WriterLocked {
        /// The diagnostic.
        detail: String,
    },
    /// The approval store cannot be opened.
    #[error("{detail}")]
    StoreOpenFailed {
        /// The diagnostic.
        detail: String,
    },
    /// The removal of expired approvals failed.
    #[error("{detail}")]
    GcFailed {
        /// The diagnostic.
        detail: String,
    },
    /// The presented attestation does not prove the approval record: it does
    /// not verify, it covers a different subject, or its version does not
    /// cover the approval's kind and lifetime.
    #[error("{detail}")]
    AttestationInvalid {
        /// The diagnostic.
        detail: String,
    },
    /// The stored approval contradicts itself, so no surface can show what an
    /// attestation would approve.
    ///
    /// Its digest, summary, destination or recovery binding does not match the
    /// stored payload.
    #[error("{detail}")]
    EntryInconsistent {
        /// The diagnostic.
        detail: String,
    },
    /// The keyring record of spent rule approvals cannot be used.
    ///
    /// Without it a rule approval could be used twice, so no rule is installed.
    #[error(
        "the record of spent rule approvals is unavailable ({reason}); the rule was not installed"
    )]
    SpentRecordUnavailable {
        /// The failed step, without the stored value.
        reason: &'static str,
    },
    /// The operator credential is no longer authorized for remote approval.
    ///
    /// It is absent from the profile's `[remote_approval] allowed_credentials`, or
    /// the credential store holds no record of it. The check reads the current
    /// state, so a removal takes effect in a running listener.
    #[error("{detail}")]
    OperatorCredentialRevoked {
        /// The diagnostic.
        detail: String,
    },
    /// The authorization for remote approval cannot be read or no longer fits.
    ///
    /// The profile or the credential store is unreadable, remote approval is off,
    /// or the chain or relying party ID changed. The request refuses instead of
    /// using an earlier copy.
    #[error("{detail}")]
    RemoteAuthorizationUnavailable {
        /// The diagnostic.
        detail: String,
    },
    /// A surface without a passkey assertion tried to approve for a protected
    /// profile.
    ///
    /// Such a consent needs an assertion from an approval credential in the
    /// owner-signed policy. A terminal or an HMAC alone does not prove the person.
    #[error("{}", Self::PRESENCE_REQUIRED)]
    PresenceRequired,
    /// The assertion is malformed, comes from a credential that the signed policy
    /// does not list, or fails verification.
    #[error("{}", Self::PRESENCE_INVALID)]
    PresenceInvalid,
    /// What the operator saw is no longer what the approval would cover.
    ///
    /// The entry or the policy changed between the display and the record, or the
    /// request names no digest of what was shown. Nothing is attested.
    #[error("{}", Self::PRESENCE_CHANGED)]
    PresenceChanged,
    /// The deadline of the challenge passed on the wall clock or the monotonic
    /// clock, or the wall clock moved before the issue time.
    #[error("{}", Self::PRESENCE_EXPIRED)]
    PresenceExpired,
    /// No open challenge matches the request, or the entry is already attested.
    #[error("{}", Self::PRESENCE_CONSUMED)]
    PresenceConsumed,
    /// The owner-signed policy cannot be verified, lists no approval credential,
    /// or is not the one the ceremony started under.
    #[error("{}", Self::PRESENCE_POLICY_UNAVAILABLE)]
    PresencePolicyUnavailable,
    /// Another request holds a lock that this one needs.
    ///
    /// The lock is that of the policy state, taken before the pin freshness check,
    /// that of the credential store, taken before the passkey counter is recorded,
    /// or that of the pending-approval store. A recorded approval stays, and a retry
    /// can complete it.
    #[error("{}", Self::PRESENCE_POLICY_BUSY)]
    PresencePolicyBusy,
    /// A listener for a signed origin runs under an earlier owner-signed policy.
    #[error("{}", Self::LISTENER_POLICY_STALE)]
    ListenerPolicyStale,
    /// The certificate that a listener would serve is not the one that the
    /// owner-signed policy pins.
    #[error(
        "The served certificate does not match the owner-signed pin; install the pinned certificate or sign a new pin."
    )]
    CertPinMismatch,
    /// The `rp_id` of remote approval is not the host of the origin that the
    /// owner signed.
    #[error(
        "The profile's remote approval rp_id is not the host of the owner-signed approval origin."
    )]
    OriginProfileMismatch,
    /// The owner-signed policy names an approval origin, and another surface
    /// tried to approve. Only that origin serves the consent.
    #[error("{}", Self::ORIGIN_SIGNED_REMOTE)]
    OriginSignedRemote,
    /// The address of a one-time remote approval listener is already in use.
    #[error(
        "Another approval listener holds the remote approval socket; approve in the running inbox."
    )]
    ListenerBusy,
    /// A TLS setting for remote approval is missing or unusable.
    #[error("Remote approval TLS configuration is unavailable: {detail}")]
    RemoteTlsUnavailable {
        /// The setting and its problem, without secrets.
        detail: String,
    },
    /// No local browser with WebAuthn user verification is available.
    #[error("{}", Self::PRESENCE_BROWSER_REQUIRED)]
    PresenceBrowserRequired,
    /// The passkey ceremony cannot start or complete.
    #[error("{}", Self::PRESENCE_UNAVAILABLE)]
    PresenceUnavailable,
    /// The operator canceled the passkey ceremony.
    #[error("{}", Self::PRESENCE_CANCELED)]
    PresenceCanceled,
    /// A remote approval without an owner-signed origin reached a protected
    /// consent.
    #[error("{}", Self::PRESENCE_REMOTE_UNSUPPORTED)]
    PresenceRemoteUnsupported,
    /// The audit row of a given consent is queued, but its delivery cannot be
    /// proved.
    ///
    /// The approval stays until it expires or is revoked. Another ceremony for it
    /// refuses with `approval.already_attested`.
    #[error(
        "delivery of this approval's consent row (generation {generation}, row {sequence}) cannot be confirmed"
    )]
    ConsentUndelivered {
        /// The queue generation of the row.
        generation: u64,
        /// The position of the row in that generation.
        sequence: u64,
    },
    /// Every slot for consent evidence is in use, so no further consent is
    /// accepted until one ends.
    #[error("Consent evidence capacity is full; retry after an existing approval ends.")]
    EvidenceCapacity,
}

impl ApprovalFailure {
    /// The refusal of a durable approval that the owner revoked.
    #[must_use]
    pub fn revoked() -> Self {
        Self::Revoked {
            detail: "this approval has been revoked; the action may already be sent, so check its status first. If it was never sent and the owner still wants it, prepare it again with another business_id".to_owned(),
        }
    }

    /// The durable record or the inbox entry of an approval is missing.
    #[must_use]
    pub fn entry_gone() -> Self {
        Self::NotFound {
            detail: "the approval of this action is gone; check the status of the action first. If it was never sent and the owner still wants it, prepare it again with another business_id".to_owned(),
        }
    }

    /// Returns the stable code of this failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unknown => "approval.unknown",
            Self::NotFound { .. } => "approval.not_found",
            Self::Revoked { .. } => "approval.revoked",
            Self::Expired { .. } => "approval.expired",
            Self::AlreadyAttested { .. } => "approval.already_attested",
            Self::UserMismatch { .. } => "approval.user_mismatch",
            Self::ClockError { .. } => "approval.clock_error",
            Self::Sha256HexError { .. } => "approval.sha256_hex_error",
            Self::KeyDecodeFailed { .. } => "approval.key_decode_failed",
            Self::KeyLengthError { .. } => "approval.key_length_error",
            Self::BindingMismatch { .. } => "approval.binding_mismatch",
            Self::GrantPersist { .. } => "approval.grant_persist",
            Self::WrongKind { .. } => "approval.wrong_kind",
            Self::Rejected { .. } => "approval.rejected",
            Self::Consumed { .. } => "approval.consumed",
            Self::RecordFailed { .. } => "approval.record_failed",
            Self::UidUnavailable { .. } => "approval.uid_unavailable",
            Self::Denied { .. } => "approval.denied",
            Self::StoreDirError { .. } => "approval.store_dir_error",
            Self::PermissionDenied { .. } => "approval.permission_denied",
            Self::InvalidNonceLength { .. } => "approval.invalid_nonce_length",
            Self::WriterLocked { .. } => "approval.writer_locked",
            Self::StoreOpenFailed { .. } => "approval.store_open_failed",
            Self::GcFailed { .. } => "approval.gc_failed",
            Self::AttestationInvalid { .. } => "approval.attestation_invalid",
            Self::EntryInconsistent { .. } => "approval.entry_inconsistent",
            Self::SpentRecordUnavailable { .. } => "approval.spent_record_unavailable",
            Self::OperatorCredentialRevoked { .. } => "approval.operator_credential_revoked",
            Self::RemoteAuthorizationUnavailable { .. } => {
                "approval.remote_authorization_unavailable"
            }
            Self::PresenceRequired => "approval.presence_required",
            Self::PresenceInvalid => "approval.presence_invalid",
            Self::PresenceChanged => "approval.presence_changed",
            Self::PresenceExpired => "approval.presence_expired",
            Self::PresenceConsumed => "approval.presence_consumed",
            Self::PresencePolicyUnavailable => "approval.presence_policy_unavailable",
            Self::PresencePolicyBusy => "approval.presence_policy_busy",
            Self::ListenerPolicyStale => "approval.listener_policy_stale",
            Self::CertPinMismatch => "approval.cert_pin_mismatch",
            Self::OriginProfileMismatch => "approval.origin_profile_mismatch",
            Self::OriginSignedRemote => "approval.origin_signed_remote",
            Self::ListenerBusy => "approval.listener_busy",
            Self::RemoteTlsUnavailable { .. } => "approve.remote_tls_unavailable",
            Self::PresenceBrowserRequired => "approval.presence_browser_required",
            Self::PresenceUnavailable => "approval.presence_unavailable",
            Self::PresenceCanceled => "approval.presence_canceled",
            Self::PresenceRemoteUnsupported => "approval.presence_remote_unsupported",
            Self::ConsentUndelivered { .. } => "approval.consent_undelivered",
            Self::EvidenceCapacity => "approval.evidence_capacity",
        }
    }

    const PRESENCE_REQUIRED: &'static str = "Protected consent requires a verified assertion from an approval credential in the owner-signed policy; use the local passkey approval page.";
    const PRESENCE_INVALID: &'static str =
        "The presence assertion is invalid; start a new approval ceremony.";
    const PRESENCE_CHANGED: &'static str =
        "The consent details have changed; reload the approval page and review them again.";
    const PRESENCE_EXPIRED: &'static str =
        "The presence challenge has expired; start a new approval ceremony.";
    const PRESENCE_CONSUMED: &'static str =
        "The presence challenge is unavailable or already used; start a new approval ceremony.";
    const PRESENCE_POLICY_UNAVAILABLE: &'static str = "The current owner-signed protected policy cannot be verified; restore a valid policy and start a new approval ceremony.";
    const PRESENCE_POLICY_BUSY: &'static str = "The owner-signed policy, the passkey records or the approval store are in use by another request; try again.";
    const LISTENER_POLICY_STALE: &'static str = "The approval listener serves an earlier owner-signed protected policy; restart it under the current policy.";
    const ORIGIN_SIGNED_REMOTE: &'static str =
        "The owner-signed policy serves protected consent at its approval origin; approve there.";
    const PRESENCE_BROWSER_REQUIRED: &'static str = "Protected consent requires a local browser with WebAuthn user verification; no approval is recorded.";
    const PRESENCE_UNAVAILABLE: &'static str =
        "The presence ceremony cannot start or complete; no approval is recorded.";
    const PRESENCE_CANCELED: &'static str = "The approval on this page is canceled. An approval that you gave on another page still counts.";
    const PRESENCE_REMOTE_UNSUPPORTED: &'static str = "Protected consent uses the local passkey page; remote approval requires a signed approval origin.";

    /// Returns the fixed text of a refusal that an approval page may show.
    ///
    /// `None` means that the text is written for a terminal, so a page must not
    /// show it.
    #[must_use]
    pub const fn presence_refusal_message(&self) -> Option<&'static str> {
        Some(match self {
            Self::PresenceRequired => Self::PRESENCE_REQUIRED,
            Self::PresenceInvalid => Self::PRESENCE_INVALID,
            Self::PresenceChanged => Self::PRESENCE_CHANGED,
            Self::PresenceExpired => Self::PRESENCE_EXPIRED,
            Self::PresenceConsumed => Self::PRESENCE_CONSUMED,
            Self::PresencePolicyUnavailable => Self::PRESENCE_POLICY_UNAVAILABLE,
            Self::PresencePolicyBusy => Self::PRESENCE_POLICY_BUSY,
            Self::PresenceBrowserRequired => Self::PRESENCE_BROWSER_REQUIRED,
            Self::PresenceUnavailable => Self::PRESENCE_UNAVAILABLE,
            Self::PresenceCanceled => Self::PRESENCE_CANCELED,
            Self::PresenceRemoteUnsupported => Self::PRESENCE_REMOTE_UNSUPPORTED,
            Self::ListenerPolicyStale => Self::LISTENER_POLICY_STALE,
            Self::OriginSignedRemote => Self::ORIGIN_SIGNED_REMOTE,
            _ => return None,
        })
    }
}

/// The limit of a context rule that [`ValidationError::ContextRuleCapsExceeded`]
/// names.
///
/// The smart-account contract sets both limits (OpenZeppelin Stellar contracts
/// v0.7.2, `smart_account/mod.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CapKind {
    /// The signers of a rule, at most 15.
    Signer,
    /// The policies of a rule, at most 5.
    Policy,
}

/// The part of the input that [`ValidationError::AddressInvalid`] names.
///
/// It must never hold the rejected value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressField {
    text: Cow<'static, str>,
    form: AddressFieldForm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressFieldForm {
    Argument,
    Check,
}

impl AddressField {
    /// Names an argument that must hold a `G...` or `M...` address. The message
    /// adds the expected form.
    #[must_use]
    pub fn argument(name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            text: name.into(),
            form: AddressFieldForm::Argument,
        }
    }

    /// Holds a complete sentence, for a check that expects another form.
    #[must_use]
    pub fn check(sentence: impl Into<Cow<'static, str>>) -> Self {
        Self {
            text: sentence.into(),
            form: AddressFieldForm::Check,
        }
    }

    /// Returns the argument name or the sentence.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for AddressField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.form {
            AddressFieldForm::Argument => write!(
                f,
                "{} is not a valid Stellar account address (expected a G... or M... strkey)",
                self.text
            ),
            AddressFieldForm::Check => f.write_str(&self.text),
        }
    }
}

/// Why an input, a profile or the state of the wallet does not permit an
/// operation.
///
/// A refusal names the argument, field or check. A variant that shows part of
/// the input says so. The other `String` fields hold public or checked data.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// An input is empty or holds only whitespace.
    #[error("`{field}` must not be empty")]
    EmptyInput {
        /// The name of the input.
        field: &'static str,
    },
    /// A contract payment breaks a rule of the wallet.
    #[error(transparent)]
    SacPayment(#[from] crate::sac_payment::SacPaymentError),

    /// The protections of the profile do not match what the owner signed, or the
    /// session is older than the protections of its profile file.
    #[error("profile.protections_enablement_invalid: {binding}")]
    ProtectionsEnablementInvalid {
        /// What does not match, as fixed text.
        binding: &'static str,
    },

    /// A protected profile has no usable oracle endpoint.
    ///
    /// A second operator must confirm what the primary endpoint reports. Otherwise
    /// one endpoint alone could mislead the wallet about the ledger.
    #[error("{}", gap.text())]
    ProtectedOracleRequired {
        /// What the profile lacks.
        gap: ProtectedOracleGap,
    },
    /// The amount names no asset, as in `100` instead of `100 XLM`.
    #[error("amount must be a decimal number, a space and the asset code (e.g. '100 XLM')")]
    AmountUnitsRequired,

    /// The amount has more than the seven decimal places of a Stellar amount.
    #[error("{field} exceeds the maximum precision of 7 decimal places")]
    AmountPrecisionExceeded {
        /// The amount argument or field.
        field: Cow<'static, str>,
    },

    /// The destination requires a memo (SEP-29), and the payment has none.
    ///
    /// An exchange cannot credit such a payment. An empty text memo counts as
    /// none.
    #[error("destination '{destination}' requires a memo but none was provided")]
    MemoRequired {
        /// The account ID of the destination.
        destination: String,
    },

    /// The memo is not valid for its type.
    #[error("memo type '{memo_type}' is not valid for this operation")]
    MemoInvalidType {
        /// The memo type and the rule it breaks, never the memo.
        memo_type: Cow<'static, str>,
    },

    /// More than one memo was given. A Stellar transaction carries at most one.
    #[error("at most one memo variant may be provided; multiple memo fields were set")]
    MemoMutuallyExclusive,

    /// A text memo holds a control character or a bidirectional override or
    /// isolate.
    ///
    /// Such a character could make an approval prompt show another text than the
    /// one that is signed.
    #[error(
        "memo text holds the control character {code_point}; control and \
         bidirectional-override characters are refused"
    )]
    MemoControlCharacter {
        /// The first refused character as `U+XXXX`, without the rest of the memo.
        code_point: String,
    },

    /// An address, or an argument checked like one, cannot be parsed.
    #[error("{field}")]
    AddressInvalid {
        /// The argument with the expected form, or the sentence of the check.
        field: AddressField,
    },

    /// An asset cannot be parsed.
    #[error("{field} is not a valid asset descriptor")]
    AssetInvalid {
        /// The argument, field or check.
        field: Cow<'static, str>,
    },

    /// No profile has the requested name.
    ///
    /// The name is not shown, because it can be a value passed in the wrong place.
    #[error(
        "the requested profile was not found in the wallet configuration; `stellar-agent profile list` shows the profiles"
    )]
    ProfileNotFound,

    /// The amount is not written as a number in the accepted form.
    #[error("{field} could not be parsed as a valid amount")]
    AmountMalformed {
        /// The amount argument or field.
        field: Cow<'static, str>,
    },

    /// The amount names another unit than its asset.
    #[error("{field} has the wrong unit; expected unit '{expected}'")]
    AmountUnitMismatch {
        /// The amount argument or field.
        field: Cow<'static, str>,
        /// The unit of the asset that the wallet accepted.
        expected: String,
    },

    /// An amount or a fee is below the least value the ledger accepts.
    #[error("{field} is below the minimum of {minimum_stroops} stroops")]
    AmountBelowMinimum {
        /// The amount or fee argument.
        field: Cow<'static, str>,
        /// The least accepted value, in stroops.
        minimum_stroops: u32,
    },

    /// The amount does not fit in the `i64` stroop field of a transaction.
    ///
    /// Use it only for that overflow. A caller relies on the code to tell it from
    /// an amount that a rule refuses.
    #[error("{field} is outside the representable i64 stroop range")]
    AmountOutOfRange {
        /// The amount argument or field.
        field: Cow<'static, str>,
    },

    /// The output format is neither `json` nor `table`, in any case.
    #[error("the output format is not recognised; accepted values are 'json' and 'table'")]
    OutputFormatInvalid,

    /// A plugin name is not 1 to 64 characters of `[a-z0-9_-]`.
    ///
    /// Another character could inject a line break, JSON or a further tool segment
    /// into the audit log.
    #[error("plugin name is invalid: {reason}")]
    InvalidPluginName {
        /// The rule that the name breaks.
        reason: String,
    },

    /// A context rule has external signers and no account as a delegated signer.
    ///
    /// An external signer is a passkey or a raw ed25519 key. The wallet cannot
    /// recover either, so their loss could lock the rule for good. A contract as a
    /// delegated signer does not count as a fallback.
    #[error(
        "external-only rule refused: {credential_count} WebAuthn passkey and/or raw Ed25519 \
         signer(s), no delegated fallback signer; pass --accept-no-delegated-fallback to \
         acknowledge the risk"
    )]
    PasskeyOnlyRuleNoDelegatedFallback {
        /// The number of external signers.
        credential_count: usize,
    },

    /// A context rule would hold more signers or policies than the contract allows.
    ///
    /// The check spares a request that the contract would refuse. The contract
    /// still decides, because the rule can change before the submission.
    #[error(
        "context rule cap exceeded: cannot add {kind:?} #{attempted} (current cap: {max}); \
         alternative: create a new rule with the additional {kind:?}, then delete the old \
         rule, or use the rule-rotation pattern"
    )]
    ContextRuleCapsExceeded {
        /// The limit that is exceeded.
        kind: CapKind,
        /// The number that the rule would hold.
        attempted: u32,
        /// The most that a rule can hold.
        max: u32,
    },

    /// An XDR argument is not valid base64 or not the expected XDR value.
    #[error("XDR argument '--{arg}' malformed: {reason}")]
    XdrArgumentMalformed {
        /// The argument, such as `install-param` or `arg[0]`.
        arg: String,
        /// The expected form, as fixed text of the wallet.
        reason: String,
    },

    /// A session rule would stay valid for more ledgers than the profile permits.
    ///
    /// The contract refuses only a ledger in the past (OpenZeppelin Stellar
    /// contracts v0.7.2, `smart_account/storage.rs`). The wallet therefore sets the
    /// upper limit itself.
    #[error(
        "session-rule horizon exceeded: requested {requested_horizon} ledgers \
         exceeds max {max_horizon} (per-profile `session_rule_max_horizon_ledgers`); \
         lower the --valid-until value or override the profile cap"
    )]
    SessionRuleHorizonExceeded {
        /// The rule, or `None` when it is not installed yet.
        rule_id_or_pending: Option<u32>,
        /// The number of ledgers from the current one to `valid_until`.
        requested_horizon: u32,
        /// The limit in ledgers, from the profile or the built-in default.
        max_horizon: u32,
    },

    /// A multicall bundle holds no invocation.
    #[error("multicall bundle must contain at least one invocation")]
    BundleEmpty,

    /// A multicall bundle holds more invocations than the wallet supports.
    #[error("bundle too large: got {got}, max {max} (configured MULTICALL_BUNDLE_CAP)")]
    BundleTooLarge {
        /// The number of invocations in the bundle.
        got: usize,
        /// The largest supported number.
        max: u32,
    },

    /// The command does not support the fee mode.
    #[error("unsupported fee mode '{mode}': {reason}")]
    UnsupportedFeeMode {
        /// The fee mode as it was given.
        mode: String,
        /// What to use instead.
        reason: String,
    },

    /// `--use-oz-relayer` was given, and this build has no relayer submission.
    #[error(
        "relayer submission is not implemented in this build; \
         re-run without --use-oz-relayer to use the default in-process path"
    )]
    RelayerNotImplemented,

    /// `--valid-until` is neither `none` nor a `u32` ledger sequence.
    #[error("--valid-until is not 'none' or a valid u32 ledger sequence")]
    ValidUntilInvalid,

    /// A setting, or a limit passed by a caller, cannot be used.
    #[error("configuration invalid for '{component}': {reason}")]
    ConfigInvalid {
        /// The setting, flag or part of the wallet.
        component: &'static str,
        /// What is wrong, without secrets.
        reason: String,
    },

    /// The name of a context rule is longer than the contract allows.
    #[error("rule name is {name_len} bytes, exceeding the OZ maximum of {max} bytes")]
    RuleNameTooLong {
        /// The length of the name in bytes.
        name_len: usize,
        /// The limit in bytes, `MAX_NAME_SIZE` of OpenZeppelin Stellar contracts
        /// v0.7.2, `smart_account/mod.rs`.
        max: usize,
    },

    /// `audit verify` finds no log at the supplied path or the path configured by the profile.
    #[error(
        "log_path must name an existing audit log file; choose an existing file and retry audit verify."
    )]
    AuditLogNotFound,

    /// A mainnet profile names no RPC endpoint.
    ///
    /// The wallet chooses no provider for real funds, so there is no default.
    #[error(
        "the mainnet profile requires an explicit RPC endpoint; set rpc_url in the profile file, or pass --rpc-url to profile init"
    )]
    MainnetRpcUrlRequired,

    /// A provider record in the profile file breaks a rule.
    #[error("profile '{name}': {source}")]
    ProviderAttestationInvalid {
        /// The name of the profile.
        name: String,
        /// The field and the correction, without the rejected value.
        #[source]
        source: crate::profile::schema::ProviderAttestationError,
    },

    /// `profile init` finds a file at its destination that it must not replace.
    ///
    /// A file with the content that `init` would write passes, so that a repeated
    /// command can finish an interrupted setup. A place that cannot be read counts
    /// as different, so this error does not prove that a file exists.
    #[error(
        "a file for this profile already exists with other content, or the place of the file cannot be read; if only its signer is missing, run `{}`, otherwise choose a different --profile name, or check the file before you remove it",
        enroll_signer_command("NAME", ENROLL_SIGNER_OPTIONS)
    )]
    ProfileAlreadyExists,

    /// The audit log and the policy window of the new profile name belong to
    /// another profile, because both names reduce to one file stem.
    #[error(
        "profile `{other}` already uses the state files this name would use; choose another --profile name"
    )]
    ProfileStateNameTaken {
        /// The profile that uses the state files.
        other: String,
    },

    /// Another command holds the lock of the profile file, so this write did not
    /// happen. Earlier writes of the same command stay.
    #[error("{PROFILE_BUSY_REASON}; run the command again")]
    ProfileBusy,

    /// A pin found another signer address in the profile file and kept it.
    #[error(
        "the profile already names another signer; see its address with `stellar-agent profile show NAME`"
    )]
    ProfileSignerAlreadyPinned,

    /// `--network` names another chain than the profile. The flag only confirms the
    /// chain and cannot change it.
    #[error(
        "`--network {flag}` does not match profile `{profile}` on `{chain}`. Remove the flag, or select a profile on that chain with `--profile NAME`."
    )]
    NetworkFlagMismatch {
        /// The network of the flag, `testnet` or `mainnet`.
        flag: String,
        /// The selected profile.
        profile: String,
        /// The chain of the profile.
        chain: String,
    },

    /// An overlay sets a field that only the profile file may set.
    #[error(
        "profile field `{field}` is read from the profile file only; remove it from the environment, the overlay, or the command line"
    )]
    ProfileNonOverlayableField {
        /// The field.
        field: &'static str,
    },

    /// An overlay sets a field to a value other than `true`, although it may only
    /// tighten that field.
    ///
    /// It has the code of [`Self::ProfileNonOverlayableField`].
    #[error(
        "profile field `{field}` may only be set to `true` outside the profile file; set it in the profile file, or remove it from the environment and the overlay"
    )]
    ProfileOverlayMayOnlyTighten {
        /// The field.
        field: &'static str,
    },

    /// The operator halted the profile. `profile resume` records its run and lifts
    /// the halt.
    ///
    /// The module [`halt`](crate::profile::halt) says which actions refuse.
    #[error(
        "profile \"{profile}\" is halted since {halted_at}{}; only the owner lifts the halt, with \"stellar-agent profile resume --profile {word}\"",
        reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default(),
        word = shell_word(profile)
    )]
    ProfileHalted {
        /// The halted profile.
        profile: String,
        /// When the halt was set, as RFC 3339 UTC.
        halted_at: String,
        /// The reason of the operator, if there is one.
        reason: Option<String>,
    },

    /// The halt marker cannot be read, which refuses like a halt.
    ///
    /// `profile resume` refuses too, because it must read the marker before it
    /// records the resume. The operator repairs or removes the file by hand, or
    /// replaces a link or a special file with `profile halt`.
    #[error(
        "the halt marker of profile \"{profile}\" cannot be read ({detail}); agent actions and \"stellar-agent profile resume --profile {word}\" stay refused until the owner repairs or removes the marker file",
        word = shell_word(profile)
    )]
    ProfileHaltUnreadable {
        /// The profile whose marker cannot be read.
        profile: String,
        /// The read failure.
        detail: String,
    },

    /// A protected profile was selected without `--profile`.
    #[error(
        "profile `{name}` carries mainnet protections and loads only with `--profile {word}`; {}",
        named_by.selection_description(),
        word = shell_word(name)
    )]
    ProtectedRequiresExplicitProfile {
        /// The selected profile.
        name: String,
        /// Where the name came from.
        named_by: crate::profile::ProfileNameSource,
    },

    /// The action does not support a testnet profile with mainnet-equivalent
    /// protections.
    #[error(
        "profile `{profile}` selects mainnet-equivalent protections on testnet; this action requires standard testnet"
    )]
    ProtectedWritesUnavailable {
        /// The profile.
        profile: String,
    },

    /// The profile file belongs to another profile than the selected one.
    ///
    /// [`profile_name_mismatch_refusal`](crate::profile::name::profile_name_mismatch_refusal)
    /// finds this. The code differs from the one of an invalid name, because the
    /// operator must correct the file and not the name.
    #[error("{detail}")]
    ProfileNameMismatch {
        /// The field to correct and the recovery, without a name or the stored value.
        detail: String,
    },

    /// An unfinished deletion blocks the profile and its name.
    ///
    /// Without the block, a new profile could lose files and keys when the
    /// deletion resumes. `profile delete <NAME>` finishes it.
    #[error("deletion record {record} blocks this profile; resume with profile delete")]
    ProfileDeletionPending {
        /// The file name of the deletion record.
        record: String,
    },

    /// The owner of a file or a keyring entry cannot be determined, so the deletion
    /// stops. What it removed before that stays removed.
    #[error("profile ownership is undetermined: {detail}")]
    ProfileOwnershipUndetermined {
        /// The problem, without content of the profile file.
        detail: String,
    },

    /// The deletion of a protected profile needs `--protected`.
    #[error("this profile is protected; pass --protected to delete it")]
    ProfileDeleteRequiresProtected,

    /// `--protected` was given for a standard profile.
    #[error("--protected is unused for this standard profile")]
    ProfileDeleteUnusedProtected,

    /// The confirmation of a deletion needs a terminal, so that no script gives it.
    #[error("profile delete requires a terminal on stdin and stderr")]
    ProfileDeleteInteractiveRequired,

    /// The operator did not confirm the deletion. Nothing changed.
    #[error("profile deletion was not confirmed; nothing changed")]
    ProfileDeleteCanceled,

    /// The profile file changed after the operator saw what a deletion removes.
    #[error("the profile document changed; deletion refuses without removing it")]
    ProfileDeleteChanged,

    /// The deletion record cannot be read or names what a deletion must not touch.
    #[error("deletion record is invalid: {detail}")]
    ProfileDeleteRecordInvalid {
        /// The problem, without content of the record.
        detail: String,
    },

    /// A resumed deletion runs with another keyring backend or store than the first
    /// run. It would leave the recorded entries behind.
    #[error("resume requires the recorded keyring backend and storage scope")]
    ProfileDeleteBackendMismatch,

    /// Another process uses the profile, so the deletion cannot take its locks.
    #[error("a profile lock is held; stop its user before deleting")]
    ProfileDeleteLocked,

    /// A file cannot be accessed before this run wrote its deletion record.
    ///
    /// A record of an earlier run stays.
    #[error("profile deletion could not access a file; correct access and retry profile delete")]
    ProfileDeleteIo,

    /// A file cannot be accessed after this run wrote its deletion record. The
    /// record stays, and the next `profile delete` resumes.
    #[error(
        "profile deletion could not access a recorded file; correct access and resume with profile delete"
    )]
    ProfileDeleteRecordedIo,

    /// A recorded resource exists again after its removal. The record stays.
    #[error(
        "recorded resources remain; stop writers and review shared references before resuming with profile delete"
    )]
    ProfileDeleteIncomplete,

    /// The profile shares a keyring entry or names one that it must not use, or a
    /// file for the comparison cannot be read.
    #[error("{detail}")]
    ProfileKeyScopeConflict {
        /// The profile name, or empty when no profile file has it.
        profile: String,
        /// The [`KeyScopeKind::as_str`](crate::profile::key_scope::KeyScopeKind::as_str)
        /// of the finding.
        kind: &'static str,
        /// The text of the finding.
        detail: String,
    },

    /// Queued audit rows that were committed are missing, changed or reordered.
    #[error("{detail}")]
    AuditOutboxRowsMissing {
        /// The audit code and the recovery command.
        detail: String,
    },

    /// The audit outbox is full. The row is not queued.
    #[error("{detail}")]
    AuditOutboxFull {
        /// The audit code and the problem.
        detail: String,
    },

    /// A row is too large for the audit log. It is not queued.
    #[error("{detail}")]
    AuditOutboxRowTooLarge {
        /// The audit code and the problem.
        detail: String,
    },

    /// The files with consent evidence do not match the state in the keyring.
    #[error("{detail}")]
    AuditOutboxEvidenceUnusable {
        /// The audit code and a fixed reason.
        detail: String,
    },

    /// The operator acknowledged an outbox loss that does not exist.
    #[error("{detail}")]
    AuditOutboxLossNotFound {
        /// The problem.
        detail: String,
    },

    /// A lock file of the audit log was replaced, or the outbox moved to a new
    /// generation during the wait for it.
    ///
    /// Two processes could otherwise each hold a lock on another file.
    #[error("{detail}")]
    AuditCarrierReplaced {
        /// The audit code and the problem.
        detail: String,
    },

    /// The keyring records no lock files for a keyed audit log.
    #[error("{detail}")]
    AuditCarriersUnbound {
        /// The audit code and the problem.
        detail: String,
    },

    /// The platform cannot tell whether a held lock file is the recorded one.
    #[error("{detail}")]
    AuditCarrierIdentityUnavailable {
        /// The audit code and the problem.
        detail: String,
    },

    /// Another process holds a lock file that the recovery needs.
    #[error("{detail}")]
    AuditCarriersBusy {
        /// The audit code and the problem.
        detail: String,
    },

    /// An interrupted change of the audit lock files left a staged generation.
    #[error("{detail}")]
    AuditCarrierBindingIncomplete {
        /// The audit code and the problem.
        detail: String,
    },

    /// The key of the audit log cannot be loaded, so the action refuses.
    ///
    /// The check runs before a signing key is used, so no value moves without an
    /// audit row. A new key helps only a log without entry tags: a tagged log takes
    /// rows only under its own key.
    #[error(
        "profile '{profile}' has no usable audit chain-root key; the command refuses to proceed \
         unaudited. A profile whose audit log carries no entry tags mints one with \
         `stellar-agent profile rotate-audit-key {word}`. A log under entry tags takes \
         rows only under its own key: restore that key to its keyring entry, or see \
         {AUDIT_RECOVERY_GUIDE}. A stored key that cannot be read or decoded is refused by the \
         rotation too",
        word = shell_word(profile)
    )]
    AuditChainKeyUnavailable {
        /// The profile.
        profile: String,
    },

    /// The audit writer cannot be opened although its key loaded.
    ///
    /// One process keeps one log path and one key for each profile name. Another
    /// path or key for that name, a writer without an anchor store and a writer
    /// that failed in this process give this error. A new key does not help.
    ///
    /// It has the code of [`Self::AuditChainKeyUnavailable`]: for a caller both mean
    /// that the action cannot be audited.
    #[error(
        "profile '{profile}' has an audit chain-root key but its audit writer could not be \
         opened; the command refuses to proceed unaudited. Rotating the audit key does not \
         fix this; check for a conflicting audit-log path or key registration for this \
         profile name"
    )]
    AuditWriterOpenFailed {
        /// The profile.
        profile: String,
    },

    /// The audit log does not match its anchor in the keyring, or a running writer
    /// finds the log changed since its last row.
    ///
    /// An older copy of a log, or a truncated one, still has a valid chain. The
    /// anchor reveals it. Someone who can restore the keyring store too can still
    /// restore an older state; with a headless backend that store is a file on the
    /// same host.
    ///
    /// Once entry tags are in force, a row after the anchor without a valid tag is a
    /// mismatch too.
    #[error(
        "profile '{profile}' has an audit log whose chain tip is not the one its anchor \
         names ({reason}); the command refuses to proceed against a log that may have been \
         rolled back or truncated. Investigate, then run \
         `stellar-agent audit reanchor --profile {word} --acknowledge-rollback` to accept \
         the current tip",
        word = shell_word(profile)
    )]
    AuditTipAnchorMismatch {
        /// The profile.
        profile: String,
        /// What does not match. A log that was replaced needs other checks by the
        /// operator than one that was changed in place.
        reason: String,
    },

    /// The anchor of the audit log is gone, although the log had one.
    ///
    /// Without this check a deleted anchor and a truncated log would pass as a new
    /// log. A log without any trace of an anchor is accepted on its first use with
    /// a key.
    #[error(
        "profile '{profile}' has an audit log with no tip anchor stored for it, although \
         {evidence}; the command refuses to proceed against a log whose anchor was removed. \
         Investigate, then run \
         `stellar-agent audit reanchor --profile {word} --acknowledge-rollback` to accept \
         the current tip",
        word = shell_word(profile)
    )]
    AuditTipAnchorMissing {
        /// The profile.
        profile: String,
        /// What shows that the log had an anchor.
        evidence: String,
    },

    /// Another wallet process holds the profile's audit writer.
    #[error(
        "profile '{profile}' cannot be audited: {AUDIT_WRITER_LOCKED}: another wallet process \
         holds this profile's audit log, usually the running stellar-agent-mcp server. \
         The log is not damaged. \
         Stop that process, retry the command, then restart the server."
    )]
    AuditWriterLocked {
        /// The profile.
        profile: String,
    },

    /// The audit log itself cannot be used, for example because its chain is broken.
    ///
    /// It has the code of [`Self::AuditChainKeyUnavailable`]. A caller reads the
    /// condition from `detail`; neither a new key nor a restart is the general
    /// remedy.
    #[error(
        "profile '{profile}' cannot be audited: {detail}; the command refuses to proceed \
         unaudited. See {AUDIT_RECOVERY_GUIDE}"
    )]
    AuditLogUnusable {
        /// The profile.
        profile: String,
        /// The condition, which starts with its own `audit.*` code.
        detail: String,
    },

    /// `audit reanchor` needs `--acknowledge-rollback`.
    ///
    /// A new anchor accepts whatever changed the log, also tampering. The operator
    /// must say that the current log is the one to trust.
    ///
    /// If the log ends in an unfinished row, the acknowledged run refuses too. The
    /// message then explains how to check the row again and remove it if it is still
    /// unfinished.
    #[error(
        "profile '{profile}' audit log would be re-anchored: stored anchor (entries:bytes): {current}, \
         log on disk (entries:bytes): {proposed}; {next_step}",
        next_step = reanchor_next_step(profile, *unfinished_row)
    )]
    AuditReanchorNotAcknowledged {
        /// The profile.
        profile: String,
        /// The anchor in force as `<rows>:<bytes>`, or `none`.
        current: String,
        /// The new anchor as `<rows>:<bytes>`.
        proposed: String,
        /// Byte offset at which an unfinished last row of the log starts, or
        /// `None` when the log ends on a complete line.
        unfinished_row: Option<u64>,
    },

    /// `audit reanchor` needs `--acknowledge-unauthenticated-tail`.
    ///
    /// The last rows have no valid tag, so nothing proves who wrote them. The flag
    /// keeps them and marks them as quarantined. A tail that ends on a rotation
    /// handoff refuses even with the flag.
    #[error(
        "profile '{profile}' audit log ends in {count} entries without a valid entry tag; nothing was written. Re-run `stellar-agent audit reanchor --profile {word}` with --acknowledge-unauthenticated-tail to keep them as quarantined entries once you have established where they came from",
        word = shell_word(profile)
    )]
    AuditUnauthenticatedTailNotAcknowledged {
        /// The profile.
        profile: String,
        /// The number of rows after the last one with a valid tag.
        count: u64,
    },

    /// The profile names another audit log or audit key than the keyring records, or
    /// that record cannot be parsed.
    ///
    /// An edited profile file could otherwise point at a new log, where no anchor
    /// reveals the missing rows.
    #[error(
        "profile '{profile}' names an audit log or audit key other than the one recorded for it in the keyring; audit writes refuse until the change is acknowledged. Confirm the change, then run `stellar-agent audit reanchor --profile {word} --acknowledge-binding-change`",
        word = shell_word(profile)
    )]
    AuditLogBindingChanged {
        /// The profile.
        profile: String,
    },

    /// `audit reanchor` found a changed binding and lacks a flag that accepts it.
    /// Nothing is written.
    #[error(
        "profile '{profile}' has a changed audit binding and the repair requires {missing}; nothing was written. Re-run `stellar-agent audit reanchor --profile {word}` with {missing} once you have confirmed the change",
        word = shell_word(profile)
    )]
    AuditBindingChangeNotAcknowledged {
        /// The profile.
        profile: String,
        /// The flag or flags to add.
        missing: &'static str,
    },

    /// A key that is not an owner key is an owner public key, or would sit at the
    /// place of one.
    ///
    /// The place is checked for every such key of the wallet, the key itself only
    /// for symmetric keys. The module [`owner_key`](crate::profile::owner_key)
    /// gives the reason.
    #[error(
        "the key for `{field}` is an owner public key or sits in the owner key namespace. Point `{field}` at its own keyring entry"
    )]
    KeyMatchesOwnerPublicKey {
        /// The profile field.
        field: &'static str,
    },

    /// A keyring reference names the reserved service of the installation's toolset
    /// pin key.
    #[error(
        "`{field}` names the reserved service `stellar-agent-toolsets`. Point `{field}` at its own profile keyring coordinate"
    )]
    InstallationKeyCoordinate {
        /// The profile field.
        field: &'static str,
    },

    /// A keyring reference names the entry of a policy pin, which only a verified
    /// policy load may write.
    #[error(
        "`{field}` names a policy pin; a policy pin changes only through a verified policy load"
    )]
    PolicyPinCoordinate {
        /// The field.
        field: &'static str,
    },

    /// The environment variable for the seed is not set.
    ///
    /// The name is not shown, because an operator can pass the seed itself there.
    #[error("the secret environment variable named by the argument is not set")]
    SecretEnvNotSet,

    /// The environment variable for the seed holds no S-strkey.
    #[error("the secret environment variable named by the argument must contain a valid S-strkey")]
    SecretEnvInvalid,

    /// The command signs and names no source for the signing key.
    #[error("{detail}")]
    SignerSourceRequired {
        /// The flags that the command accepts.
        detail: String,
    },

    /// Signing for a protected profile does not read a seed from the environment.
    ///
    /// Each child process and any process that can read this environment would see
    /// the seed. The refusal comes before a keyring read or a request.
    #[error(
        "runtime signing for a profile with mainnet protections does not read a seed from the environment"
    )]
    ProtectedSecretEnvRefused,

    /// A protected profile lacks a classic fee cap.
    ///
    /// The cap is missing in the profile file or in the signed policy. A fee that
    /// no cap bounds and that the caller did not name also refuses.
    #[error(
        "the protected profile lacks a required classic per-operation fee cap; set \
         classic_max_fee_per_op_stroops in the profile file and in the signed policy"
    )]
    ClassicFeeCapRequired,

    /// A classic fee per operation is above the lowest cap in force.
    ///
    /// The text names the source of the fee and of the cap, because the remedy
    /// depends on both.
    #[error("{}", fee_above_cap_text(*per_op, *cap, *bound, fee_source))]
    FeeAboveCap {
        /// The fee per operation in stroops, when the wallet derived it.
        per_op: DerivedFee,
        /// The cap in force, in stroops.
        cap: u32,
        /// Where that cap comes from.
        bound: FeeBound,
        /// Where the fee came from.
        fee_source: FeeSource,
    },

    /// The fee for all operations does not fit in the `u32` fee field.
    #[error(
        "classic_fee_per_op_stroops multiplied by the operation count must fit in u32; \
         lower classic_fee_per_op_stroops."
    )]
    FeeTotalOverflow {
        /// The number of operations in the transaction.
        op_count: u32,
    },

    /// A classic transaction holds more operations than the protocol allows.
    #[error(
        "a transaction holds at most {max_ops} operations and this one has {op_count}; \
         split it into several transactions."
    )]
    OperationCountExceeded {
        /// The number of operations in the transaction.
        op_count: usize,
        /// The most operations of a transaction.
        max_ops: u32,
    },

    /// The stored spending window of a protected profile cannot be verified.
    ///
    /// What the profile has spent is then unknown, so no command replaces the state.
    /// The operator creates a profile under a new name.
    #[error(
        "policy.window_state_unverifiable: the policy window-state of protected profile \
         '{profile}' cannot be verified ({defect}). No verb recovers such state; create a profile under a new name."
    )]
    WindowStateUnverifiable {
        /// The profile.
        profile: String,
        /// A stable label of the defect.
        defect: &'static str,
    },

    /// The stored spending window belongs to another network than the profile.
    #[error(
        "the profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name."
    )]
    WindowChainMismatch,

    /// The stored spending window does not say which network it belongs to.
    #[error(
        "spending state has no complete authenticated network provenance. No verb recovers such state; create a profile under a new name."
    )]
    WindowChainUnverifiable,

    /// The reset of the spending window needs the signature of the policy owner.
    #[error(
        "profile '{profile}' reset-window-state requires the policy owner's signature through --owner-secret-env; the reset changes no window state"
    )]
    ResetWindowStateOwnerRequired {
        /// The profile.
        profile: String,
    },

    /// The owner seed for a reset belongs to another key than the pinned owner.
    #[error(
        "profile '{profile}' reset-window-state owner {derived} does not match pinned owner {pinned}; the reset changes no window state"
    )]
    ResetWindowStateOwnerMismatch {
        /// The profile.
        profile: String,
        /// The public key of the given seed.
        derived: String,
        /// The public key in the policy pin.
        pinned: String,
    },

    /// The signature of the owner does not cover this reset.
    #[error(
        "profile '{profile}' reset-window-state owner signature does not verify over this reset; the reset changes no window state"
    )]
    ResetWindowStateSignatureInvalid {
        /// The profile.
        profile: String,
    },

    /// An open authorization blocks the reset, because it could still be spent
    /// without a record afterward.
    #[error(
        "profile '{profile}' holds {open} open authorization(s); reset-window-state \
         refuses until each is used or expires"
    )]
    ResetWindowStateOpenAuthorizations {
        /// The profile.
        profile: String,
        /// The number of open authorizations.
        open: usize,
    },

    /// A newer build wrote the spending window, so this build cannot judge what a
    /// reset would remove. Nothing changes.
    #[error(
        "the policy window-state of profile '{profile}' cannot be reset: policy window-state \
         version must be supported by this build; use the build that wrote the file"
    )]
    ResetWindowStateNewerVersion {
        /// The profile.
        profile: String,
    },

    /// A new account would start with less than two base reserves, which the ledger
    /// refuses without a sponsor.
    #[error("the starting balance of a new account must be at least {minimum}, two base reserves")]
    StartingBalanceBelowReserve {
        /// Two base reserves.
        minimum: crate::StellarAmount,
    },

    /// A payment of a protected profile names no business ID.
    #[error(
        "business_id is required: name the operation with 1 to 64 printable ASCII bytes, \
         without spaces. If an earlier call may have started the operation, use the business_id \
         of that call"
    )]
    BusinessIdRequired,

    /// The business ID is not 1 to 64 printable ASCII bytes without spaces.
    #[error(
        "business_id must hold 1 to 64 printable ASCII bytes, without spaces; choose another id"
    )]
    BusinessIdInvalid,

    /// The wallet cannot match the business ID to this request.
    ///
    /// The text claims no difference and sends the caller to the status first: an
    /// operation under this ID can be an unsettled payment, and a new ID could pay
    /// it twice.
    #[error(
        "business_id cannot be matched to this request; check the status of the operation under \
         this business_id before you use another business_id"
    )]
    OperationBusinessIdConflict,

    /// The signed policy changed before the first attempt of a waiting action.
    #[error("{OPERATION_POLICY_RESIGNED_MESSAGE}")]
    OperationPolicyResigned,

    /// The business ID names a closed operation that keeps too little to compare.
    ///
    /// The text is the one of [`Self::OperationBusinessIdConflict`]. A separate
    /// variant lets a surface point to the status of the earlier payment.
    #[error("{}", ValidationError::OperationBusinessIdConflict)]
    CompactedOperationConflict,

    /// A commit names another business ID than its preparation.
    #[error(
        "business_id differs from the one the preparation returned; repeat the prepared business_id"
    )]
    OperationBusinessIdMismatch,

    /// A status call omits both selectors, supplies a malformed hash, or names two operations.
    #[error("{detail}")]
    StatusSelectors {
        /// The rule that the call breaks.
        detail: &'static str,
    },

    /// No stored operation has the business ID.
    #[error(
        "no retained operation has this business_id; that does not prove that nothing was sent"
    )]
    OperationUnknown,

    /// An open operation blocks the reset of the spending window.
    #[error(
        "the spending window holds {open} open operation(s); the reset refuses until each ends"
    )]
    ResetOperationsOpen {
        /// The number of operations that have not ended.
        open: usize,
    },

    /// The policy pin cannot be read, so no total budget can be accounted.
    ///
    /// This also happens before any spending, when the window is still empty.
    #[error("total-budget accounting requires a readable policy pin ({detail})")]
    TotalEpochUnavailable {
        /// Why the pin cannot be read.
        detail: String,
    },

    /// A debit was sized under another policy than the pinned one.
    #[error("the total-budget debit was sized under a policy other than the pinned one")]
    TotalEpochStale,

    /// The pinned policy already has total-budget debits of an earlier build, which
    /// this build cannot count.
    #[error(
        "the spending window cannot account for total-budget debits recorded by an earlier \
         build; the owner signs and installs a new policy"
    )]
    TotalEpochRetired,

    /// The allowance for unlisted recipients is spent, and only a policy authorizes
    /// the payment. An approval for this payment lets it pass.
    #[error("the unlisted-recipient allowance is spent; this payment needs a per-payment approval")]
    UnlistedApprovalRequired,

    /// A spending sum does not fit in its integer type. Nothing is recorded.
    #[error("the spending sum overflows; nothing was recorded")]
    AccountingOverflow,

    /// An amount or a native fee for the accounting is negative.
    #[error("a policy accounting amount or fee is invalid")]
    AccountingInvalid,

    /// An approval that can still be answered blocks the reset of the spending
    /// window.
    #[error("the spending window holds {pending} pending approval(s)")]
    ResetApprovalsPending {
        /// The number of such approvals.
        pending: usize,
    },

    /// The audit row of an operation step cannot be written, so the step is not
    /// recorded.
    #[error(
        "the audit row of the operation step could not be appended ({detail}); nothing was recorded"
    )]
    AuditAppendFailed {
        /// The failure of the writer, without secrets.
        detail: String,
    },
}

/// What a protected profile lacks for its oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectedOracleGap {
    /// The profile sets no `oracle_provider_url`.
    UrlMissing,
    /// The profile has the URL and no `providers.oracle` record.
    RecordMissing,
}

impl ProtectedOracleGap {
    /// What is missing and how to supply it.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::UrlMissing => {
                "the profile sets no oracle_provider_url; enablement and protected \
                 writes require an oracle endpoint run by another operator; set \
                 oracle_provider_url and its providers.oracle record in the profile file"
            }
            Self::RecordMissing => {
                "the profile sets oracle_provider_url without a providers.oracle \
                 record; enablement and protected writes require the record; add \
                 providers.oracle with the oracle's operator and host and \
                 independent_of_primary = true to the profile file"
            }
        }
    }
}

/// Where a classic fee per operation came from, which decides the remedy that
/// [`ValidationError::FeeAboveCap`] names.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeSource {
    /// The wallet took it from the fee statistics.
    Selected {
        /// The percentile, such as `p95`.
        percentile: String,
    },
    /// The caller gave it with `--fee`.
    Explicit,
    /// The caller gave it in a named argument, such as `fee` over MCP.
    ExplicitArgument {
        /// The name of the argument.
        argument: &'static str,
    },
    /// The profile sets it in `classic_fee_per_op_stroops`.
    ProfileDefault,
    /// The built-in default, when neither caller nor profile sets a fee.
    CommandDefault,
    /// The wallet decoded it from an envelope.
    Envelope,
}

/// The source of the cap in a [`ValidationError::FeeAboveCap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeBound {
    /// The profile's `classic_max_fee_per_op_stroops`.
    Profile,
    /// The owner-signed policy's `classic_max_fee_per_op_stroops`.
    SignedPolicy,
    /// The profile and the signed policy, which set the same cap.
    Both,
    /// The fee the approved request allows.
    ApprovedRequest,
}

impl FeeBound {
    fn cap_name(self, cap: u32) -> String {
        match self {
            Self::Profile => format!("the profile cap of {cap} stroops"),
            Self::SignedPolicy => format!("the signed policy's cap of {cap} stroops"),
            Self::Both => {
                format!("the cap of {cap} stroops in the profile and in the signed policy")
            }
            Self::ApprovedRequest => format!("the {cap} stroops of the approved request"),
        }
    }

    fn cap_name_beside_chosen_fee(self, cap: u32) -> String {
        match self {
            Self::Profile => "classic_max_fee_per_op_stroops".to_owned(),
            _ => self.cap_name(cap),
        }
    }

    const fn remedy(self) -> &'static str {
        match self {
            Self::Profile => "raise classic_max_fee_per_op_stroops",
            Self::SignedPolicy => {
                "have the owner sign a policy with a higher classic_max_fee_per_op_stroops"
            }
            Self::Both => {
                "have the owner raise classic_max_fee_per_op_stroops in the profile file and in a \
                 newly signed policy"
            }
            Self::ApprovedRequest => "prepare the request again and have the owner approve it",
        }
    }
}

/// The fee per operation in a cap refusal, if the wallet derived it.
///
/// A fee that the caller or the profile chose is a rejected value, and an error
/// must not repeat one. The private field makes [`DerivedFee::new`] decide.
///
/// It is a `u64`, because the fee of a presented envelope can exceed a `u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedFee(Option<u64>);

impl DerivedFee {
    /// Keeps `per_op` unless the caller or the profile chose it.
    #[must_use]
    pub fn new(per_op: u64, fee_source: &FeeSource) -> Self {
        match fee_source {
            FeeSource::Explicit
            | FeeSource::ExplicitArgument { .. }
            | FeeSource::ProfileDefault => Self(None),
            FeeSource::Selected { .. } | FeeSource::CommandDefault | FeeSource::Envelope => {
                Self(Some(per_op))
            }
        }
    }

    /// The fee in stroops, or `None` if it was chosen.
    #[must_use]
    pub fn stroops(self) -> Option<u64> {
        self.0
    }
}

fn explicit_fee_above_cap_text(argument: &str, cap: u32, bound: FeeBound) -> String {
    format!(
        "{argument} must be a per-operation stroop amount within {}; lower {argument} or {}.",
        bound.cap_name_beside_chosen_fee(cap),
        bound.remedy()
    )
}

/// What the operator does after the re-anchor report for `profile`, given the
/// byte offset of an unfinished last row.
///
/// The offset counts only once no process appends: a running one can complete
/// the row and leave another unfinished. A log cut before that row can agree
/// with its anchor, and then needs no re-anchor. Verification uses the log of the named profile.
fn reanchor_next_step(profile: &str, unfinished_row: Option<u64>) -> String {
    match unfinished_row {
        None => "this accepts the current log as authoritative and cannot be undone: \
                 re-run with --acknowledge-rollback once you have established why the log changed. \
                 The proposal describes the log as it is now; the repair adds its own entries, may \
                 append queued ones, and reports the resulting anchor"
            .to_owned(),
        Some(offset) => format!(
            "the last row, which starts at byte {offset}, is not complete, and \
             --acknowledge-rollback refuses such a log: stop the processes that use this log and \
             run this command again, because a running one can still be writing the row. If the \
             row is still reported, keep a copy of the file outside its folder, cut the file at \
             the byte that run names, then run `stellar-agent audit verify --profile {}`; --acknowledge-rollback is \
             needed only if that refuses the log",
            shell_word(profile)
        ),
    }
}

fn fee_above_cap_text(
    per_op: DerivedFee,
    cap: u32,
    bound: FeeBound,
    fee_source: &FeeSource,
) -> String {
    let per_op = per_op.stroops().unwrap_or_default();
    let cap_name = bound.cap_name(cap);
    let remedy = bound.remedy();
    match fee_source {
        FeeSource::Selected { percentile } => format!(
            "auto-selected per-operation fee {per_op} stroops (percentile {percentile}) exceeds \
             {cap_name}; {remedy} or accept a lower fee percentile"
        ),
        FeeSource::Explicit => explicit_fee_above_cap_text("--fee", cap, bound),
        FeeSource::ExplicitArgument { argument } => {
            explicit_fee_above_cap_text(argument, cap, bound)
        }
        FeeSource::ProfileDefault => format!(
            "classic_fee_per_op_stroops must not exceed {}; lower classic_fee_per_op_stroops or \
             {remedy}.",
            bound.cap_name_beside_chosen_fee(cap)
        ),
        FeeSource::CommandDefault => format!(
            "the default per-operation fee {per_op} stroops exceeds {cap_name}; pass an explicit \
             fee within the cap or {remedy}"
        ),
        FeeSource::Envelope => {
            let prepare_again = "prepare the transaction again with a fee within the cap";
            let remedy = match bound {
                FeeBound::Profile => prepare_again.to_owned(),
                FeeBound::SignedPolicy | FeeBound::Both => format!("{prepare_again} or {remedy}"),
                // Its remedy already prepares the transaction again.
                FeeBound::ApprovedRequest => remedy.to_owned(),
            };
            format!(
                "the envelope's per-operation fee {per_op} stroops exceeds {cap_name}; {remedy}"
            )
        }
    }
}

/// The code in a successful report whose consent row waits in the audit outbox.
/// It is not an error.
pub const AUDIT_OUTBOX_QUEUED: &str = "audit.outbox_queued";

/// The reason [`ValidationError::ProfileBusy`] gives before it names the command
/// to run. `pool init` names another command after it.
pub const PROFILE_BUSY_REASON: &str = "another command is changing this profile";

/// Wire code of [`ValidationError::ProfileSignerAlreadyPinned`].
pub const PROFILE_SIGNER_ALREADY_PINNED: &str = "profile.signer_already_pinned";

impl ValidationError {
    /// An [`Self::AddressInvalid`] for the argument or field `name`. See
    /// [`AddressField::argument`].
    #[must_use]
    pub fn address_argument(name: impl Into<Cow<'static, str>>) -> Self {
        Self::AddressInvalid {
            field: AddressField::argument(name),
        }
    }

    /// An [`Self::AddressInvalid`] with the fixed sentence of a check. See
    /// [`AddressField::check`].
    #[must_use]
    pub fn address_check(sentence: impl Into<Cow<'static, str>>) -> Self {
        Self::AddressInvalid {
            field: AddressField::check(sentence),
        }
    }

    /// The stable wire code.
    ///
    /// Its namespace names the part of the wallet that refuses, such as `audit.` or
    /// `profile.`. The [`WalletError::category`] is still
    /// [`ErrorCategory::Validation`].
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SacPayment(reason) => reason.code(),
            Self::EmptyInput { .. } => "validation.empty_input",
            Self::AmountUnitsRequired => "validation.amount_units_required",
            Self::AmountPrecisionExceeded { .. } => "validation.amount_precision_exceeded",
            Self::MemoRequired { .. } => "validation.memo_required",
            Self::MemoInvalidType { .. } => "validation.memo_invalid_type",
            Self::MemoMutuallyExclusive => "validation.memo_mutually_exclusive",
            Self::MemoControlCharacter { .. } => "validation.memo_control_character",
            Self::AddressInvalid { .. } => "validation.address_invalid",
            Self::AssetInvalid { .. } => "validation.asset_invalid",
            Self::ProfileNotFound => "validation.profile_not_found",
            Self::AmountMalformed { .. }
            | Self::AmountUnitMismatch { .. }
            | Self::AmountBelowMinimum { .. } => "validation.amount_malformed",
            Self::AmountOutOfRange { .. } => "validation.amount_out_of_range",
            Self::OutputFormatInvalid => "validation.output_format_invalid",
            Self::InvalidPluginName { .. } => "validation.invalid_plugin_name",
            Self::PasskeyOnlyRuleNoDelegatedFallback { .. } => {
                "validation.passkey_only_rule_no_delegated_fallback"
            }
            Self::ContextRuleCapsExceeded { .. } => "validation.context_rule_caps_exceeded",
            Self::XdrArgumentMalformed { .. } => "validation.xdr_argument_malformed",
            Self::SessionRuleHorizonExceeded { .. } => "validation.session_rule_horizon_exceeded",
            Self::BundleEmpty => "validation.bundle_empty",
            Self::BundleTooLarge { .. } => "validation.bundle_too_large",
            Self::UnsupportedFeeMode { .. } => "validation.unsupported_fee_mode",
            Self::RelayerNotImplemented => "validation.relayer_not_implemented",
            Self::ValidUntilInvalid => "validation.valid_until_invalid",
            Self::ConfigInvalid { .. } => "validation.config_invalid",
            Self::RuleNameTooLong { .. } => "validation.rule_name_too_long",
            Self::AuditLogNotFound { .. } => "audit.log_not_found",
            Self::MainnetRpcUrlRequired { .. } => "validation.mainnet_rpc_url_required",
            Self::ProviderAttestationInvalid { .. } => "validation.provider_attestation_invalid",
            Self::ProfileAlreadyExists { .. } => "validation.profile_already_exists",
            Self::ProfileStateNameTaken { .. } => "validation.profile_state_name_taken",
            Self::ProfileBusy => "profile.busy",
            Self::ProfileSignerAlreadyPinned => PROFILE_SIGNER_ALREADY_PINNED,
            Self::ProfileNameMismatch { .. } => "profile.name_mismatch",
            Self::ProfileDeletionPending { .. } => "profile.deletion_pending",
            Self::ProfileOwnershipUndetermined { .. } => "profile.ownership_undetermined",
            Self::ProfileDeleteRequiresProtected => "profile.delete_requires_protected",
            Self::ProfileDeleteUnusedProtected => "profile.delete_unused_protected",
            Self::ProfileDeleteInteractiveRequired => "profile.delete_interactive_required",
            Self::ProfileDeleteCanceled => "profile.delete_canceled",
            Self::ProfileDeleteChanged => "profile.delete_changed",
            Self::ProfileDeleteRecordInvalid { .. } => "profile.delete_record_invalid",
            Self::ProfileDeleteBackendMismatch => "profile.delete_backend_mismatch",
            Self::ProfileDeleteLocked => "profile.delete_locked",
            Self::ProfileDeleteIo => "profile.delete_io",
            Self::ProfileDeleteRecordedIo => "profile.delete_io",
            Self::ProfileDeleteIncomplete => "profile.delete_incomplete",

            Self::ProfileKeyScopeConflict { .. } => "profile.key_scope_conflict",
            Self::NetworkFlagMismatch { .. } => "profile.network_flag_mismatch",
            Self::ProfileNonOverlayableField { .. } | Self::ProfileOverlayMayOnlyTighten { .. } => {
                "profile.non_overlayable_field"
            }
            Self::ProtectedRequiresExplicitProfile { .. } => {
                "profile.protected_requires_explicit_profile"
            }
            Self::ProtectedWritesUnavailable { .. } => {
                crate::profile::protections::PROTECTED_WRITES_UNAVAILABLE_CODE
            }
            Self::ProfileHalted { .. } => crate::profile::halt::HALTED_CODE,
            Self::ProfileHaltUnreadable { .. } => crate::profile::halt::HALT_UNREADABLE_CODE,
            Self::AuditChainKeyUnavailable { .. } => "audit.chain_key_unavailable",
            Self::AuditWriterOpenFailed { .. } => "audit.chain_key_unavailable",
            Self::AuditTipAnchorMismatch { .. } => "audit.tip_anchor_mismatch",
            Self::AuditTipAnchorMissing { .. } => "audit.tip_anchor_missing",
            Self::AuditOutboxRowsMissing { .. } => "audit.outbox_rows_missing",
            Self::AuditOutboxFull { .. } => "audit.outbox_full",
            Self::AuditOutboxRowTooLarge { .. } => "audit.outbox_row_too_large",
            Self::AuditOutboxEvidenceUnusable { .. } => "audit.outbox_evidence_unusable",
            Self::AuditOutboxLossNotFound { .. } => "audit.outbox_loss_not_found",
            Self::AuditCarrierReplaced { .. } => "audit.carrier_replaced",
            Self::AuditCarriersUnbound { .. } => "audit.carriers_unbound",
            Self::AuditCarrierIdentityUnavailable { .. } => "audit.carrier_identity_unavailable",
            Self::AuditCarriersBusy { .. } => "audit.carriers_busy",
            Self::AuditCarrierBindingIncomplete { .. } => "audit.carrier_binding_incomplete",
            Self::AuditWriterLocked { .. } | Self::AuditLogUnusable { .. } => {
                "audit.chain_key_unavailable"
            }
            Self::AuditReanchorNotAcknowledged { .. }
            | Self::AuditUnauthenticatedTailNotAcknowledged { .. }
            | Self::AuditBindingChangeNotAcknowledged { .. } => {
                "validation.acknowledgement_required"
            }
            Self::AuditLogBindingChanged { .. } => "audit.log_binding_changed",
            Self::InstallationKeyCoordinate { .. } => "validation.installation_key_coordinate",
            Self::PolicyPinCoordinate { .. } => "validation.policy_pin_coordinate",
            Self::KeyMatchesOwnerPublicKey { .. } => "validation.key_matches_owner_public_key",
            Self::SecretEnvNotSet { .. } => "validation.secret_env_not_set",
            Self::SecretEnvInvalid { .. } => "validation.secret_env_invalid",
            Self::SignerSourceRequired { .. } => "validation.signer_source_required",
            Self::ProtectedSecretEnvRefused => "validation.protected_secret_env_refused",
            Self::ProtectionsEnablementInvalid { .. } => "profile.protections_enablement_invalid",
            Self::ProtectedOracleRequired { .. } => "profile.protected_oracle_required",
            Self::ClassicFeeCapRequired => "validation.classic_fee_cap_required",
            Self::FeeAboveCap { .. } => "fees.percentile_exceeds_cap",
            Self::FeeTotalOverflow { .. } => "validation.fee_total_overflow",
            Self::OperationCountExceeded { .. } => "validation.operation_count_exceeded",
            Self::WindowChainMismatch => "policy.window_chain_mismatch",
            Self::WindowChainUnverifiable => "policy.window_chain_unverifiable",
            Self::ResetWindowStateOwnerRequired { .. } => {
                "profile.reset_window_state_owner_required"
            }
            Self::ResetWindowStateOwnerMismatch { .. } => {
                "profile.reset_window_state_owner_mismatch"
            }
            Self::ResetWindowStateSignatureInvalid { .. } => {
                "profile.reset_window_state_signature_invalid"
            }
            Self::ResetWindowStateNewerVersion { .. } => "profile.reset_window_state_newer_version",
            Self::WindowStateUnverifiable { .. } => "policy.window_state_unverifiable",
            Self::ResetWindowStateOpenAuthorizations { .. } => {
                "profile.reset_window_state_open_authorizations"
            }
            Self::StartingBalanceBelowReserve { .. } => "validation.starting_balance_below_reserve",
            Self::BusinessIdRequired => "validation.business_id_required",
            Self::BusinessIdInvalid => "validation.business_id_invalid",
            Self::OperationBusinessIdConflict | Self::CompactedOperationConflict => {
                "operation.business_id_conflict"
            }
            Self::OperationPolicyResigned => "operation.policy_resigned",
            Self::OperationBusinessIdMismatch => "operation.business_id_mismatch",
            Self::StatusSelectors { .. } => "validation.usage_error",
            Self::OperationUnknown => "operation.unknown",
            Self::ResetOperationsOpen { .. } => "reset.operations_open",
            Self::TotalEpochUnavailable { .. } => "policy.total_epoch_unavailable",
            Self::TotalEpochStale => "policy.total_epoch_stale",
            Self::TotalEpochRetired => "policy.total_epoch_retired",
            Self::UnlistedApprovalRequired => "policy.approval_required",
            Self::AccountingOverflow => "policy.accounting_overflow",
            Self::AccountingInvalid => "policy.accounting_invalid",
            Self::ResetApprovalsPending { .. } => "reset.approvals_pending",
            Self::AuditAppendFailed { .. } => "audit.append_failed",
        }
    }
}

/// What identifies a signed request that may have left the wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedRequest {
    /// The last ledger at which its authorization is valid.
    pub ledger: Option<u32>,
    /// The hash of the transaction that the endpoint reported as failed.
    pub tx_hash: Option<String>,
    /// The hash of the signed envelope, computed by the wallet.
    pub envelope_hash: Option<String>,
}

impl SignedRequest {
    /// Adds the known values to `details` and keeps its other keys.
    pub fn add_details(&self, details: &mut Option<serde_json::Value>) {
        if let Some(ledger) = self.ledger {
            insert_detail(details, "signature_expiration_ledger", ledger.into());
        }
        if let Some(hash) = &self.tx_hash {
            insert_detail(details, "tx_hash", hash.clone().into());
        }
        if let Some(hash) = &self.envelope_hash {
            insert_detail(details, "envelope_hash", hash.clone().into());
        }
    }
}

/// Returns the `details` of an error envelope as an object that takes further
/// fields.
///
/// Absent and `null` details give an empty object. Any other value that is not
/// an object, such as a string, is kept under `detail`.
#[must_use]
pub fn details_object(
    details: Option<serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    match details {
        Some(serde_json::Value::Object(fields)) => fields,
        None | Some(serde_json::Value::Null) => serde_json::Map::new(),
        Some(other) => serde_json::Map::from_iter([("detail".to_owned(), other)]),
    }
}

/// Sets `field` to `value` in the `details` of an error envelope and keeps what
/// they hold, as [`details_object`] describes.
pub fn insert_detail(
    details: &mut Option<serde_json::Value>,
    field: &str,
    value: serde_json::Value,
) {
    let mut fields = details_object(details.take());
    fields.insert(field.to_owned(), value);
    *details = Some(serde_json::Value::Object(fields));
}

/// The advice for a retry after a signed request may have left the wallet.
#[must_use]
pub fn signed_retry(ledger: Option<u32>) -> String {
    let bound = ledger.map_or_else(String::new, |n| format!(" (ledger {n})"));
    format!(
        "A signed object left the wallet, so check the operation or receipt status before retrying. If neither is available, retry only after the signature has expired{bound} and the account shows that nothing happened."
    )
}

/// The text of [`NetworkError::RpcCredentialRejected`] for an error that names no
/// endpoint.
pub const RPC_CREDENTIAL_REFUSED: &str = "the RPC endpoint refused the credential; check the \
     credential the profile configures for this endpoint";

/// The command that stores an RPC credential anew. The errors that print it
/// know no profile, so `NAME` and `ROLE` stand for the values. `--force`
/// replaces a stored credential and changes nothing when none is stored.
const ENROLL_RPC_CREDENTIAL_COMMAND: &str =
    "stellar-agent profile enroll-rpc-credential --profile NAME --role ROLE --force";

/// The transaction of an envelope that carries no signatures, for
/// [`NetworkError::EnvelopeUnsigned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MissingSignatures {
    /// The only transaction of an envelope without a fee bump.
    #[error("the envelope carries no signatures")]
    Transaction,
    /// The outer transaction of a fee bump.
    #[error("the fee-bump transaction carries no signatures")]
    FeeBump,
    /// The inner transaction of a fee bump.
    #[error("the inner transaction of the fee bump carries no signatures")]
    Inner,
    /// Both transactions of a fee bump.
    #[error("neither the fee-bump transaction nor its inner transaction carries a signature")]
    FeeBumpAndInner,
}

/// A failure of an endpoint, or a refusal that protects a write to the network.
///
/// A URL in a field has no path, query or user information, because these can
/// hold a credential.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetworkError {
    /// The oracle cannot confirm what the primary endpoint reports.
    #[error("{reason}")]
    WitnessUnavailable {
        /// The reason, without text from the endpoint.
        reason: WitnessUnavailableReason,
    },
    /// The oracle and the primary endpoint report different values.
    #[error(
        "{diagnostic}; the wallet did not sign or send. Retry the action; \
         if the disagreement persists, investigate both endpoints",
        diagnostic = witness_disagreement(*entry, *field, *sequence_delta)
    )]
    WitnessDivergence {
        /// The ledger entry or simulation that differs.
        entry: crate::cross_check::WitnessEntry,
        /// The field that differs.
        field: crate::cross_check::WitnessField,
        /// The distance between two account sequence numbers, when these differ.
        sequence_delta: Option<u64>,
    },

    /// The transaction or the ledger state differs from the intent that the
    /// operation stored.
    ///
    /// A claimable balance also gives this error when it is gone.
    #[error(
        "{INTENT_DIVERGENCE}; the wallet did not sign or send. Prepare the action again under its business id"
    )]
    IntentDivergence,

    /// The endpoint did not answer in time, or the time for the send passed before
    /// the first send.
    #[error("RPC endpoint '{url}' timed out after {timeout_secs}s")]
    RpcTimeout {
        /// The endpoint without path and query.
        url: String,
        /// The time limit in seconds.
        timeout_secs: u64,
    },

    /// A request to an endpoint failed, or the outcome of a submission is unknown.
    ///
    /// Besides a failed connection this covers an error answer, an answer that the
    /// client cannot parse and a refused Friendbot URL. A submission with a receipt
    /// also gives it without a request, when the receipt settles no outcome.
    #[error("RPC endpoint '{url}' is unreachable: {reason}")]
    RpcUnreachable {
        /// The endpoint without path and query, or a fixed label when there is none.
        url: String,
        /// The cause, without secrets.
        reason: String,
    },

    /// Friendbot funds no accounts on mainnet.
    #[error(
        "friendbot is not available on mainnet; switch to testnet or fund the account manually"
    )]
    FriendbotMainnetForbidden,

    /// The network has no such account.
    #[error("account '{account_id}' was not found on the network")]
    AccountNotFound {
        /// The account ID in full. Redact it before logging.
        account_id: String,
    },

    /// This path must not write to mainnet.
    ///
    /// The build lacks the feature `mainnet-write`, or the operation or entry point
    /// has no mainnet authorization. An endpoint that looks like mainnet or reports
    /// mainnet also refuses here. No policy and no key lifts the refusal.
    #[error("this mainnet write is structurally refused")]
    MainnetWriteForbidden,

    /// The session has no verified evidence for a protected write.
    ///
    /// The engine, the policy, the enablement or the profile context is missing or
    /// changed after the wallet verified it.
    #[error("this protected write lacks its engine, policy, enablement or profile context")]
    ProtectedWriteRefused,

    /// An authorization does not fit the action, or a fact that it binds no longer
    /// holds.
    ///
    /// The text names no check, so that an agent cannot probe for it. The log has
    /// the check for the operator.
    #[error("the protected write was refused before submission; nothing was sent")]
    ProtectedAuthorizationRefused,

    /// A profile with mainnet protections refuses a headless keyring backend.
    ///
    /// Such a backend is one file on the same host. Someone who restores an older
    /// copy of it together with a truncated audit log makes both agree again, so the
    /// anchor could not reveal the rollback.
    #[error(
        "a profile with mainnet protections needs a platform keyring; this process uses the \
         {backend} keyring backend (STELLAR_AGENT_KEYRING_BACKEND). Unset \
         STELLAR_AGENT_KEYRING_BACKEND and run with the platform keyring"
    )]
    ProtectedKeyringBackendUnsupported {
        /// `headless-env`, `headless-dpapi`, or `unrecognized` for another value.
        backend: &'static str,
    },

    /// Horizon answered with an unexpected HTTP status.
    #[error("Horizon API is unavailable (HTTP {status})")]
    HorizonUnavailable {
        /// The HTTP status.
        status: u16,
    },

    /// An answer of the endpoint cannot be decoded.
    #[error("RPC method '{method}' returned a malformed response: {detail}")]
    RpcResponseMalformed {
        /// The JSON-RPC method.
        method: String,
        /// The problem, without secrets.
        detail: String,
    },

    /// Two endpoints report different values, so the caller must not go on.
    ///
    /// One endpoint may lie or may be behind. A new simulation shows whether the
    /// difference lasts.
    #[error("{context} differs between primary and secondary RPC; re-simulate")]
    RpcDivergence {
        /// What differs, as fixed text without the values.
        context: String,
    },

    /// Friendbot reported success, and the endpoint did not show the account in
    /// time.
    #[error(
        "Friendbot funded account '{account_id}' but it did not become visible on RPC \
         within {waited_secs}s"
    )]
    FriendbotFundingNotConfirmed {
        /// The account ID in full. Redact it before logging.
        account_id: String,
        /// How long the wallet waited, in seconds.
        waited_secs: u64,
    },

    /// Friendbot answered that the account already exists or has its funds.
    ///
    /// The wallet knows this only from the text of the answer, so check the balance
    /// first. An earlier attempt may have created the account.
    #[error(
        "account '{account_id}' is already funded or was created by an earlier Friendbot attempt; check its balance before continuing"
    )]
    FriendbotAccountAlreadyFunded {
        /// The account ID in full. Redact it before logging.
        account_id: String,
    },

    /// The endpoint serves another network than the caller declared.
    ///
    /// The transaction would land on a network that nobody checked. The text shows
    /// only the public passphrases of testnet and mainnet. The name of a private
    /// network must not reach a log or an agent.
    #[error(
        "the RPC endpoint serves network '{}' but '{}' was declared; refusing to submit",
        .server,
        render_network_passphrase(.expected)
    )]
    EndpointNetworkMismatch {
        /// The declared passphrase in full, which `Debug` also shows.
        expected: String,
        /// The class of the reported passphrase.
        server: ReportedPassphrase,
    },

    /// The endpoint did not report a usable network.
    ///
    /// The wallet then cannot know where a transaction would land, so it does not
    /// send.
    #[error("the network identity of RPC endpoint '{url}' could not be determined; not submitting")]
    EndpointIdentityUnavailable {
        /// The endpoint without path and query.
        url: String,
    },

    /// A read before the send used up the time budget. Nothing was sent.
    ///
    /// All reads before a send share one budget. The timeout of the submission
    /// covers only the send and the wait for the result.
    #[error(
        "the {read} did not answer within the pre-send budget of {budget_secs} s; nothing was sent"
    )]
    PreSendTimeout {
        /// The fixed name of the read.
        read: String,
        /// The budget in seconds.
        budget_secs: u64,
    },

    /// The endpoint is unhealthy, or its latest ledger is not current by the host
    /// clock.
    ///
    /// The check comes before the account read of a payment. A stalled endpoint
    /// could otherwise supply an old sequence number or fee.
    #[error("the endpoint is not ready for a transaction: {reason}")]
    EndpointNotReady {
        /// The failed check. Text of the endpoint in it is scrubbed of the URL and the
        /// credential.
        reason: String,
    },

    /// The endpoint runs a protocol version that this release is not tested with.
    ///
    /// Protected and mainnet submissions refuse. Others only log a warning.
    #[error(
        "the RPC endpoint runs protocol version {protocol_version}, outside the supported \
         range {supported_min} to {supported_max}; not submitting"
    )]
    UnsupportedProtocolVersion {
        /// The reported version.
        protocol_version: u32,
        /// The lowest supported version.
        supported_min: u32,
        /// The highest supported version.
        supported_max: u32,
    },

    /// The envelope is signed for mainnet, and the endpoint serves another network.
    ///
    /// Anyone who sees such an envelope can send it to mainnet.
    #[error(
        "the envelope carries a signature produced for mainnet and the endpoint \
         serves another network; not submitting"
    )]
    EnvelopeSignedForMainnet,

    /// A signature fits no ed25519 signer of the source accounts, neither for the
    /// network of the endpoint nor for mainnet.
    #[error(
        "transaction_xdr must contain signatures that verify against a source-account \
         signer on the selected network; rebuild and sign the envelope for that network."
    )]
    EnvelopeSignatureUnverifiable,

    /// A transaction of the envelope has no signature.
    ///
    /// Each layer of a fee bump needs its own. The signature of the outer one gives
    /// no authority for the inner operations.
    #[error("{missing}; sign it before submitting")]
    EnvelopeUnsigned {
        /// The transaction without a signature.
        missing: MissingSignatures,
    },

    /// The RPC credential in the keyring, or the one to store, breaks a rule for
    /// such values.
    #[error(
        "the RPC credential in keyring entry '{entry}' {reason}; store the provider's key, \
         at most 1024 bytes, without control characters and not `.` or `..` in a path, with \
         `{command}`",
        command = ENROLL_RPC_CREDENTIAL_COMMAND
    )]
    RpcCredentialInvalid {
        /// The keyring entry as `service/account`.
        entry: String,
        /// The broken rule, without the value.
        reason: crate::profile::schema::RpcCredentialDefect,
    },

    /// A client cannot send the RPC credential: the value, its placement or the
    /// endpoint URL breaks a rule.
    #[error(
        "the RPC credential {reason}, so it cannot be sent; correct the stored value with \
         `{command}`, or the placement or the endpoint URL in the profile file",
        command = ENROLL_RPC_CREDENTIAL_COMMAND
    )]
    RpcCredentialUnusable {
        /// The broken rule, without the value or the URL.
        reason: crate::profile::schema::RpcCredentialDefect,
    },

    /// The endpoint refused the credential. A retry does not help.
    #[error(
        "RPC endpoint '{url}' answered a request with HTTP {status}; \
         check the credential the profile configures for this endpoint"
    )]
    RpcCredentialRejected {
        /// The endpoint without path and query.
        url: String,
        /// The HTTP status, 401 or 403.
        status: u16,
    },

    /// The endpoint read the account at an older ledger than it reported before.
    ///
    /// The answer could hold a sequence number or balance that no longer applies.
    #[error(
        "the account read answers from ledger {latest_ledger}, below the endpoint's readiness \
         ledger {readiness_ledger}"
    )]
    AccountLedgerRegressed {
        /// The ledger of the account answer.
        latest_ledger: u32,
        /// The ledger that the endpoint reported when it was checked.
        readiness_ledger: u32,
    },
}

/// Why the oracle could not confirm a value.
///
/// An `authority` is the host and port of the oracle without path and query.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WitnessUnavailableReason {
    /// The profile names no oracle.
    #[error(
        "cross-check unavailable: this action requires the oracle endpoint and the profile \
         sets no oracle_provider_url; set oracle_provider_url and [providers.oracle] in the \
         profile file"
    )]
    OracleNotConfigured,
    /// No threshold says how much of the asset needs the oracle.
    ///
    /// A protected profile takes the threshold only from its signed policy. Another
    /// profile may take it from its file.
    #[error(
        "cross-check unavailable: no cross-check threshold applies to asset '{asset}'; for \
         a protected profile the owner adds \"{asset}\" = \"{}\" under cross_check_thresholds in \
         the [protections] or [mainnet] table of the policy and signs the policy again; \
         for any other profile add it to the [cross_check_thresholds] table of the profile file",
        crate::cross_check::SMALLEST_TOKEN_THRESHOLD
    )]
    NoThresholdForAsset {
        /// The asset.
        asset: crate::asset_id::CanonicalAsset,
    },
    /// The client cannot be built from `oracle_provider_url`.
    #[error(
        "cross-check unavailable: the client for oracle '{authority}' could not be built; \
         correct oracle_provider_url in the profile file"
    )]
    ClientConstruction {
        /// The oracle.
        authority: String,
    },
    /// The oracle serves another network than the profile.
    #[error(
        "cross-check unavailable: oracle '{authority}' serves a network other than the \
         profile's; correct oracle_provider_url in the profile file"
    )]
    IdentityNetworkMismatch {
        /// The oracle.
        authority: String,
    },
    /// The oracle did not report its network.
    #[error(
        "cross-check unavailable: oracle '{authority}' did not establish its network \
         identity; check that the endpoint is reachable, then retry"
    )]
    IdentityUnavailable {
        /// The oracle.
        authority: String,
    },
    /// The oracle runs a protocol version that this release does not support.
    #[error(
        "cross-check unavailable: oracle '{authority}' runs an unsupported protocol \
         version; choose another oracle endpoint"
    )]
    IdentityProtocolUnsupported {
        /// The oracle.
        authority: String,
    },
    /// The oracle did not answer in time.
    #[error(
        "cross-check unavailable: oracle '{authority}' did not answer within {seconds}s; \
         retry, or check the endpoint"
    )]
    DeadlineExhausted {
        /// The oracle.
        authority: String,
        /// The time limit in seconds.
        seconds: u64,
    },
    /// All read attempts failed in the connection.
    #[error(
        "cross-check unavailable: oracle '{authority}' could not be read after {attempts} \
         attempts; retry, or check the endpoint"
    )]
    Transport {
        /// The oracle.
        authority: String,
        /// The number of attempts.
        attempts: u32,
    },
    /// The wallet cannot use the answer.
    #[error(
        "cross-check unavailable: oracle '{authority}' returned an answer the wallet could \
         not use; choose another oracle endpoint"
    )]
    InvalidAnswer {
        /// The oracle.
        authority: String,
    },
    /// The transaction differs from the values that the oracle confirmed.
    ///
    /// Without this check a confirmed value would say nothing about what is signed.
    #[error(
        "{diagnostic}; the wallet did not sign or send. Build the action again",
        diagnostic = envelope_mismatch(part)
    )]
    EnvelopeMismatch {
        /// `source`, `sequence`, `operation`, `memo`, `value`, `envelope` or
        /// `authorization`.
        part: &'static str,
    },
}

// A signed request supplies its own retry advice.
const SEQUENCE_NUMBER_STALE: &str = "the transaction sequence number is stale";

const INTENT_DIVERGENCE: &str =
    "the transaction or the ledger state it reads differs from the intent its operation stored";

fn envelope_mismatch(part: &str) -> String {
    format!(
        "cross-check refused: the transaction's {part} does not match the observations the witness compares"
    )
}

fn witness_disagreement(
    entry: crate::cross_check::WitnessEntry,
    field: crate::cross_check::WitnessField,
    delta: Option<u64>,
) -> String {
    use crate::cross_check::{WitnessEntry, WitnessField};
    let delta = if matches!(
        entry,
        WitnessEntry::SourceAccount | WitnessEntry::FunderAccount
    ) && field == WitnessField::Sequence
        && let Some(n) = delta
    {
        format!(" (sequence delta {n})")
    } else {
        String::new()
    };
    format!(
        "cross-check refused: the primary RPC and the oracle disagree on the {entry} {field}{delta}"
    )
}

/// The network that an endpoint reported, without a private passphrase.
///
/// The type cannot hold another text, so `Debug` cannot show one either.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReportedPassphrase(&'static str);

impl ReportedPassphrase {
    /// Reduces `passphrase` to the testnet or mainnet constant, or to
    /// `<other network>`.
    #[must_use]
    pub fn from_reported(passphrase: &str) -> Self {
        Self(render_network_passphrase(passphrase))
    }

    /// The passphrase of testnet or mainnet, or `<other network>`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for ReportedPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Shows a public passphrase and hides any other, whose network may be private.
/// An error text can reach a log or an agent.
fn render_network_passphrase(passphrase: &str) -> &'static str {
    if passphrase == crate::profile::caip2::TESTNET_PASSPHRASE {
        crate::profile::caip2::TESTNET_PASSPHRASE
    } else if passphrase == crate::profile::caip2::MAINNET_PASSPHRASE {
        crate::profile::caip2::MAINNET_PASSPHRASE
    } else {
        "<other network>"
    }
}

impl NetworkError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::WitnessUnavailable { .. } => "network.witness_unavailable",
            Self::WitnessDivergence { .. } | Self::IntentDivergence => "simulation.divergence",
            Self::RpcTimeout { .. } => "network.rpc_timeout",
            Self::RpcUnreachable { .. } => "network.rpc_unreachable",
            Self::FriendbotMainnetForbidden => "network.friendbot_mainnet_forbidden",
            Self::AccountNotFound { .. } => "network.account_not_found",
            Self::MainnetWriteForbidden => "network.mainnet_write_forbidden",
            Self::ProtectedWriteRefused => "network.protected_write_refused",
            Self::ProtectedAuthorizationRefused => "network.protected_authorization_refused",
            Self::ProtectedKeyringBackendUnsupported { .. } => {
                "network.protected_keyring_backend_unsupported"
            }
            Self::HorizonUnavailable { .. } => "network.horizon_unavailable",
            Self::RpcResponseMalformed { .. } => "network.rpc_response_malformed",
            Self::RpcDivergence { .. } => "network.rpc_divergence",
            Self::FriendbotFundingNotConfirmed { .. } => "network.friendbot_funding_not_confirmed",
            Self::FriendbotAccountAlreadyFunded { .. } => {
                "network.friendbot_account_already_funded"
            }
            Self::EndpointNetworkMismatch { .. } => "network.endpoint_network_mismatch",
            Self::EndpointIdentityUnavailable { .. } => "network.endpoint_identity_unavailable",
            Self::EndpointNotReady { .. } => "network.endpoint_not_ready",
            Self::PreSendTimeout { .. } => "network.pre_send_timeout",
            Self::UnsupportedProtocolVersion { .. } => "network.unsupported_protocol_version",
            Self::EnvelopeSignedForMainnet => "network.envelope_signed_for_mainnet",
            Self::EnvelopeSignatureUnverifiable { .. } => "network.envelope_signature_unverifiable",
            Self::EnvelopeUnsigned { .. } => "network.envelope_unsigned",
            Self::RpcCredentialInvalid { .. }
            | Self::RpcCredentialUnusable { .. }
            | Self::RpcCredentialRejected { .. } => "network.rpc_credential_refused",
            Self::AccountLedgerRegressed { .. } => "account.ledger_regressed",
        }
    }
}

/// The detail of a refusal to sign for mainnet without a submission.
///
/// It contains the code of [`NetworkError::MainnetWriteForbidden`], so that a
/// caller recognizes the same rule behind both refusals.
pub const MAINNET_SIGNING_REFUSAL_DETAIL: &str =
    "signing is structurally refused on mainnet (network.mainnet_write_forbidden)";

/// Why a keyring read gives no usable key. The text has the remedy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyringMissingCause {
    /// The store has no such entry.
    MissingEntry,
    /// The session has no credential store of the platform.
    NoDefaultStore,
    /// The entry holds no S-strkey.
    InvalidSecret,
}

impl std::fmt::Display for KeyringMissingCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingEntry => {
                "the configured keyring entry must exist; provision or select the required entry."
            }
            Self::NoDefaultStore => {
                "a platform keychain must be available for this session; start and unlock macOS \
                 Keychain, GNOME Keyring, KWallet, or Windows Credential Manager."
            }
            Self::InvalidSecret => {
                "the configured keyring entry must hold an S-strkey; provision or select the \
                 required entry."
            }
        })
    }
}

/// A keyring that cannot be used, or a signer that is not the expected one.
///
/// No variant holds a seed. Public keys and profile names appear in the text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// The unlock window of a wallet has ended, so it no longer signs.
    #[error("the keyring is locked; unlock it before proceeding")]
    KeyringLocked,

    /// The credential store failed.
    #[error("keyring operation failed: {detail}")]
    KeyringPlatformError {
        /// Fixed labels and numeric codes only. The error text of the store must not
        /// enter, because it can hold a credential.
        detail: String,
    },

    /// The Windows Credential Manager refuses a session without interactive logon.
    ///
    /// A service, an SSH session and a scheduled task are such sessions. The
    /// variant exists because the remedy differs from any other store failure.
    #[error(
        "Windows Credential Manager requires an interactive logon session; \
         this process is running in a non-interactive session (service, SSH, \
         or scheduled task) and cannot access the credential store; run the \
         command from an interactive desktop session, or set \
         STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi to use the DPAPI \
         file-backed headless keyring instead"
    )]
    KeyringInteractiveSessionRequired,

    /// The keyring gives no usable key.
    #[error("{cause}")]
    KeyringNotFound {
        /// The reason.
        cause: KeyringMissingCause,
    },

    /// The environment selects a headless keyring that cannot be set up.
    #[error("headless keyring configuration is invalid: {detail}")]
    KeyringConfigInvalid {
        /// The variable or condition at fault, never the key.
        detail: String,
    },

    /// The user refused to sign on the hardware device.
    #[error("the user refused the signing request on the hardware device")]
    HardwareUserRefused,

    /// The protected profile names no valid signer key.
    #[error("{}", if *reason == "malformed" {
        format!("profile `{profile}` has a malformed `mcp_signer_default.account`; correct the profile file, then run `{}`", enroll_signer_command(profile, ENROLL_SIGNER_OPTIONS))
    } else {
        format!("profile `{profile}` has no enrolled signer identity; run `{}` first", enroll_signer_command(profile, ENROLL_SIGNER_OPTIONS))
    })]
    EnrolledSignerUnpinned {
        /// The profile.
        profile: String,
        /// `placeholder` or `malformed`.
        reason: &'static str,
    },

    /// The enrolled signer cannot sign for this protected profile.
    ///
    /// The profile changed on disk, or the identity record is missing, unreadable or
    /// bound to something else. The text names a repair only where it can help.
    #[error(
        "{}",
        format_enrolled_identity_unusable(profile, reason, enrolled.as_deref(), *source_flag)
    )]
    EnrolledIdentityUnusable {
        /// The profile.
        profile: String,
        /// The broken rule as a stable label, such as `owner_mismatch`.
        reason: &'static str,
        /// The G-strkey to pass as the source, when the source is wrong.
        enrolled: Option<String>,
        /// The flag that takes the source, if there is one.
        source_flag: Option<&'static str>,
    },

    /// The key that would sign is not the enrolled key of the protected profile.
    #[error("signer `{derived}` is not the enrolled signer `{enrolled}` of profile `{profile}`")]
    EnrolledSignerMismatch {
        /// The profile.
        profile: String,
        /// The enrolled public key.
        enrolled: String,
        /// The public key of the resolved signer.
        derived: String,
    },

    /// The signing key does not belong to the expected account.
    ///
    /// The check stops a signature by a key that the caller did not mean.
    #[error("signing key public key '{got}' does not match {what} '{expected}'")]
    SignerKeyMismatch {
        /// What names the expected key, such as `--source`.
        what: &'static str,
        /// The expected public key as it was given, or the expected form.
        expected: String,
        /// The public key of the signer, or a fixed text for an invalid one.
        got: String,
    },

    /// This kind of signer cannot make the requested signature.
    ///
    /// An ed25519 signer makes no WebAuthn assertion, and a passkey signs no
    /// transaction.
    #[error("signer kind '{signer_kind}' cannot fulfil '{requested_primitive}'")]
    SignerKindMismatch {
        /// The kind of the signer, such as `software`.
        signer_kind: &'static str,
        /// The signing method that was called.
        requested_primitive: &'static str,
    },
}

/// Shared by the approval page and the refusal for an unattempted action.
pub const OPERATION_POLICY_RESIGNED_MESSAGE: &str = "the rules were signed again after this action was prepared, so it can no longer be sent; \
     prepare it again with another business_id";

/// The browser can report the same refusal without either account.
pub const ENROLLED_SIGNER_MISMATCH_CODE: &str = "auth.enrolled_signer_mismatch";

/// The approval page does not disclose either account to the browser.
pub const ENROLLED_SIGNER_MISMATCH_MESSAGE: &str = "the enrolled signer changed after this action was prepared, so it can no longer be sent; \
     prepare it again with another business_id";

/// The server must reload its signer when the saved and loaded profiles disagree.
pub const DISK_DISAGREEMENT: &str = "disk_disagreement";

/// Identifies the capacity limit that sending or revoking a waiting action can free.
pub const WAITING_OPERATIONS: &str = "waiting_operations";

fn format_enrolled_identity_unusable(
    profile: &str,
    reason: &str,
    enrolled: Option<&str>,
    source_flag: Option<&str>,
) -> String {
    match reason {
        DISK_DISAGREEMENT => format!(
            "the enrolled signer identity of profile `{profile}` cannot be used ({reason}); \
             the saved profile names another signer than the loaded one: restart the MCP server, \
             and remove any setting that overrides the signer"
        ),
        "public_key_mismatch" | "fee_source_mismatch" => match enrolled {
            Some(address) => {
                let flag = source_flag.map_or_else(String::new, |flag| format!(" with `{flag}`"));
                format!(
                    "the enrolled signer identity of profile `{profile}` cannot be used \
                     ({reason}); the enrolled signer is `{address}`; pass it as the source{flag}"
                )
            }
            None => format!(
                "the enrolled signer identity of profile `{profile}` cannot be used ({reason}); \
                 pass the profile's enrolled signer as the source"
            ),
        },
        "missing" | "malformed" | "unsupported_version" | "malformed_key" | "unsupported_role" => {
            format!(
                "the enrolled signer identity of profile `{profile}` cannot be used ({reason}); \
                 run `{}`",
                enroll_signer_command(profile, REPAIR_SIGNER_OPTIONS)
            )
        }
        "unbound" | "owner_mismatch" | "binding_signature_invalid" => format!(
            "the enrolled signer identity of profile `{profile}` cannot be used ({reason}); \
             run `{}`",
            bind_signer_command(profile)
        ),
        _ => {
            format!("the enrolled signer identity of profile `{profile}` cannot be used ({reason})")
        }
    }
}

impl AuthError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyringLocked => "auth.keyring_locked",
            Self::KeyringPlatformError { .. } => "auth.keyring_platform_error",
            Self::KeyringInteractiveSessionRequired => "auth.keyring_interactive_session_required",
            Self::KeyringNotFound { .. } => "auth.keyring_not_found",
            Self::KeyringConfigInvalid { .. } => "auth.keyring_config_invalid",
            Self::HardwareUserRefused => "auth.hardware_user_refused",
            Self::EnrolledSignerUnpinned { .. } => "auth.enrolled_signer_unpinned",
            Self::EnrolledSignerMismatch { .. } => ENROLLED_SIGNER_MISMATCH_CODE,
            Self::EnrolledIdentityUnusable { .. } => "auth.enrolled_identity_unusable",
            Self::SignerKeyMismatch { .. } => "auth.signer_key_mismatch",
            Self::SignerKindMismatch { .. } => "auth.signer_kind_mismatch",
        }
    }
}

/// A hardware device, keyring value, unlock or clock in a state that stops the
/// wallet.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WalletStateError {
    /// No hardware wallet is connected.
    #[error("no hardware wallet device was found; connect the device and try again")]
    HardwareNotFound,

    /// The hardware wallet did not answer in time.
    #[error("the hardware wallet device timed out; confirm the device is responsive")]
    HardwareTimeout,

    /// Another application is open on the hardware wallet.
    #[error("hardware wallet has wrong app open (expected '{expected}', got '{got}')")]
    HardwareWrongApp {
        /// The application to open.
        expected: String,
        /// The application that is open.
        got: String,
    },

    /// The Stellar application on the Ledger does not permit blind signing.
    ///
    /// A signature over a transaction hash needs it. The user must change a setting,
    /// not the application.
    #[error(
        "blind signing is disabled on the Ledger Stellar app; \
        enable it in the app settings and retry"
    )]
    HardwareBlindSigningDisabled,

    /// A value in the keyring cannot be decoded.
    #[error("keyring store is corrupted and cannot be read: {detail}")]
    KeyringCorrupted {
        /// Which value, without its content.
        detail: String,
    },

    /// The browser cannot be used for a WebAuthn request.
    #[error("WebAuthn browser-handoff bridge is not available on this system")]
    PlatformAuthenticatorUnavailable,

    /// The browser handoff of a WebAuthn request failed.
    #[error("WebAuthn browser-handoff bridge error: {reason}")]
    PlatformAuthenticatorError {
        /// The cause, without credential or signature bytes.
        reason: String,
    },

    /// The authenticator does not have the requested passkey.
    #[error(
        "passkey credential not found on the platform authenticator; re-register the credential"
    )]
    PasskeyCredentialNotFound,

    /// A wallet cannot be unlocked for signing.
    ///
    /// The time limit of the profile is out of range, or the memory for the seed
    /// cannot be locked although that is required.
    #[error("wallet unlock failed: {detail}")]
    UnlockFailed {
        /// The text of the [`WalletLifecycleError`](crate::wallet::WalletLifecycleError),
        /// which holds no seed.
        detail: String,
    },

    /// The system clock gives no usable time.
    #[error("system clock error: {detail}")]
    ClockError {
        /// The cause.
        detail: String,
    },
}

impl WalletStateError {
    /// The error for a clock read that failed in the wallet module.
    #[must_use]
    pub fn clock_error(error: &crate::wallet::WalletLifecycleError) -> Self {
        Self::ClockError {
            detail: error.to_string(),
        }
    }

    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::HardwareNotFound => "wallet_state.hardware_not_found",
            Self::HardwareTimeout => "wallet_state.hardware_timeout",
            Self::HardwareWrongApp { .. } => "wallet_state.hardware_wrong_app",
            Self::HardwareBlindSigningDisabled => "wallet_state.hardware_blind_signing_disabled",
            Self::KeyringCorrupted { .. } => "wallet_state.keyring_corrupted",
            Self::PlatformAuthenticatorUnavailable => {
                "wallet_state.platform_authenticator_unavailable"
            }
            Self::PlatformAuthenticatorError { .. } => "wallet_state.platform_authenticator_error",
            Self::PasskeyCredentialNotFound => "wallet_state.passkey_credential_not_found",
            Self::UnlockFailed { .. } => "wallet_state.unlock_failed",
            Self::ClockError { .. } => "wallet.clock_error",
        }
    }
}

/// Data that breaks the format of the protocol.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// An XDR value cannot be encoded or decoded.
    #[error("XDR codec operation failed: {detail}")]
    XdrCodecFailed {
        /// Which value failed and why, without secrets.
        detail: String,
    },
}

impl ProtocolError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::XdrCodecFailed { .. } => "protocol.xdr_codec_failed",
        }
    }
}

/// The ledger refused an operation.
///
/// When the network refused a sent payment, [`Self::TrustlineMissing`] and
/// [`Self::DestinationInvalid`] hold addresses in short form. A value that the
/// sent envelope does not give, or an asset with an invalid code, is a placeholder
/// such as `unknown`. [`Self::PaymentUnderfunded`] and all other cases hold
/// addresses in full: shorten them before logging.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LedgerError {
    /// The source account has too little of the asset.
    ///
    /// A result of the network names no amount and gives
    /// [`Self::PaymentUnderfunded`].
    #[error("insufficient balance of {asset}: have {have}, need {need}")]
    InsufficientBalance {
        /// The checked asset, `XLM` or `CODE:ISSUER`.
        asset: String,
        /// The available amount.
        have: String,
        /// The needed amount.
        need: String,
    },

    /// The network refused a sent payment, because the source account holds too
    /// little of the asset.
    ///
    /// The result of the network names neither the amounts nor the asset. The code
    /// is that of [`Self::InsufficientBalance`].
    #[error(
        "insufficient balance of {}",
        asset.as_deref().unwrap_or("the payment's asset")
    )]
    PaymentUnderfunded {
        /// The asset of the wallet's own payment, `XLM` or `CODE:ISSUER`. `None`
        /// when the asset cannot be identified.
        asset: Option<String>,
    },

    /// The destination cannot take part in the operation, for example because the
    /// account does not exist.
    #[error("destination '{destination}' is not a valid destination for this operation")]
    DestinationInvalid {
        /// The destination, in short form or as a placeholder when the network
        /// refused a sent payment.
        destination: String,
    },

    /// An account has no trustline for the asset.
    #[error("account '{account}' is missing a trustline for asset '{asset}'")]
    TrustlineMissing {
        /// A balance check gives `CODE:ISSUER`. A network refusal after submission
        /// gives a short issuer or a placeholder.
        asset: String,
        /// The account, in short form or as a placeholder when the network
        /// refused a sent payment.
        account: String,
    },

    /// The new limit cannot cover the balance and buying liabilities, or removal has no line.
    #[error(
        "the trustline limit is below the balance plus open buy offers, or there is no \
         trustline to remove; to remove one, first move the whole balance away and cancel the offers"
    )]
    TrustlineLimitInvalid,

    /// An operation failed with a result that has no variant of its own.
    #[error("operation '{op}' failed with result code '{result_code}'")]
    OpFailed {
        /// The type of the operation.
        op: String,
        /// The name of the result, such as `NoTrust` or `op_bad_auth`.
        result_code: String,
    },
}

impl LedgerError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InsufficientBalance { .. } | Self::PaymentUnderfunded { .. } => {
                "ledger.insufficient_balance"
            }
            Self::DestinationInvalid { .. } => "ledger.destination_invalid",
            Self::TrustlineMissing { .. } => "ledger.trustline_missing",
            Self::TrustlineLimitInvalid => "ledger.trustline_limit_invalid",
            Self::OpFailed { .. } => "ledger.op_failed",
        }
    }
}

/// Shortens a transaction hash to its first and last eight characters.
fn redact_tx_hash_display(hash: &str) -> String {
    if hash.len() > 16 {
        crate::hex::redact_hex_first8_last8(hash)
    } else {
        hash.to_owned()
    }
}

/// How the authorization entries of an envelope differ from the signed ones.
///
/// The type holds no data, so an error cannot leak an entry or a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AuthMismatchReason {
    /// An entry was added or removed.
    EntryCountMismatch,
    /// The number of entries is equal, and an entry changed or moved.
    EntryMutated,
    /// The envelope is not a transaction with exactly one `InvokeHostFunction`
    /// operation. A fee bump also counts as another shape.
    NotSingleInvokeHostFunction,
}

impl AuthMismatchReason {
    /// The stable label for codes, audit rows and messages.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::EntryCountMismatch => "entry_count_mismatch",
            Self::EntryMutated => "entry_mutated",
            Self::NotSingleInvokeHostFunction => "not_single_invoke_host_function",
        }
    }
}

impl std::fmt::Display for AuthMismatchReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// A submission that the wallet refused, that failed, or whose outcome is
/// unknown.
///
/// A hash field holds the full hash, and the text shows a shortened one. Redact
/// the field before logging.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SubmissionError {
    /// The sequence number of the transaction does not fit the account.
    #[error("{SEQUENCE_NUMBER_STALE}; rebuild the transaction with the current sequence")]
    SequenceNumberStale,

    /// The endpoint refused the transaction at the send.
    #[error("the transaction is malformed: {detail}")]
    TxMalformed {
        /// The text of the endpoint, scrubbed of its URL and credential.
        detail: String,
    },

    /// The wallet already recorded this transaction, or another one that uses the
    /// same sequence number or approval.
    ///
    /// A second send could pay twice.
    #[error(
        "transaction '{redacted}' was already submitted",
        redacted = redact_tx_hash_display(hash)
    )]
    TxAlreadySubmitted {
        /// The hash of the recorded transaction.
        hash: String,
    },

    /// The outcome of the submission is unknown.
    ///
    /// The signed transaction may have reached the network and may still apply.
    /// Settle it by its hash. A new submission could pay twice.
    #[error(
        "transaction '{redacted}' was not confirmed within {seconds}s; its outcome is unknown: \
         settle it by its transaction hash and do not resubmit",
        redacted = redact_tx_hash_display(tx_hash)
    )]
    TxTimeout {
        /// The hash of the transaction.
        tx_hash: String,
        /// The time limit of the submission in seconds.
        seconds: u64,
    },

    /// The inner transaction of a fee bump failed. The fee is spent.
    #[error(
        "fee-bump inner transaction rejected (code={inner_result_code}, inner_hash={inner_tx_hash_redacted})"
    )]
    FeeBumpInnerRejected {
        /// The name of the inner result, such as `TxBadSeq`.
        inner_result_code: String,
        /// The hash of the inner transaction, already shortened.
        inner_tx_hash_redacted: String,
    },

    /// The authorization entries changed between signing and submission.
    ///
    /// The transaction would then carry an authorization that nobody checked.
    #[error("auth-entry fingerprint mismatch before submission: reason={reason}")]
    AuthMismatch {
        /// How the entries differ.
        reason: AuthMismatchReason,
    },

    /// An earlier attempt with the same envelope is recorded as failed. Nothing was
    /// sent now.
    ///
    /// The record does not prove that the envelope reached the network: an attempt
    /// that was never sent is recorded as failed too. A retry gives the same answer.
    #[error("transaction recorded as failed (code={code})")]
    OnChainFailed {
        /// The code that the record holds.
        code: String,
    },

    /// The record of a submission cannot be written or read, so this call sends
    /// nothing.
    ///
    /// The record comes before the send. Without it the wallet could not settle the
    /// transaction, count it against a limit or audit it.
    #[error("the submission could not be durably recorded, so nothing was sent: {detail}")]
    RecordUnavailable {
        /// Which record failed and why, without secrets.
        detail: String,
    },

    /// The receipts cannot be read, so the wallet cannot tell whether an approval
    /// was already used. Nothing is signed or sent.
    #[error("the submission receipt store could not be read, so nothing was sent: {detail}")]
    ReceiptStoreUnreadable {
        /// The failure, without secrets.
        detail: String,
    },

    /// The spending window does not hold the decision that a settlement names.
    ///
    /// Only that decision permits the audit row of a settlement. A receipt or a
    /// copied identifier does not prove one.
    #[error("Authenticated settlement evidence is unavailable.")]
    SettlementUnverifiable,

    /// The endpoint reported another hash than the wallet computed.
    ///
    /// The endpoint then describes another transaction. The record keeps the hash
    /// of the wallet and stays open.
    #[error(
        "the endpoint reported transaction hash '{server_redacted}' for a transaction whose local hash is '{local_redacted}'",
        local_redacted = redact_tx_hash_display(local),
        server_redacted = redact_tx_hash_display(server)
    )]
    HashMismatch {
        /// The hash that the wallet computed from the envelope.
        local: String,
        /// The hash that the endpoint reported.
        server: String,
    },

    /// Smart account intent accounting cannot establish a durable charge.
    #[error(
        "Smart-account intent recording is unavailable ({class}). Existing exposed charges remain."
    )]
    IntentRecordUnavailable {
        /// The fixed failure class.
        class: &'static str,
    },

    /// The signing request or envelope differs from the admitted authority.
    #[error(
        "The signing request or final transaction does not match its admitted intent ({field}). Existing exposed charges remain."
    )]
    IntentBindingMismatch {
        /// The fixed mismatching field.
        field: &'static str,
    },

    /// The spending window has no room for the operation. Nothing is recorded.
    #[error("{}", if *detail == WAITING_OPERATIONS {
        format!("too many prepared actions of this profile wait ({detail}); send one, revoke one \
                 with `stellar-agent approve revoke`, or wait until one expires; nothing was recorded")
    } else {
        format!("the operation exceeds the spending window's capacity ({detail}); nothing was recorded")
    })]
    OperationCapacity {
        /// The limit: `envelope_size`, `file_size`, `intent_size`, `record_size` or
        /// `waiting_operations`.
        detail: &'static str,
    },

    /// An attempt of the operation has no outcome yet.
    #[error("the operation already has an attempt in progress; wait for its outcome")]
    OperationAttemptOpen,

    /// The operation has used all its attempts.
    #[error("the operation has used all of its attempts; start a new operation")]
    OperationAttemptLimit,

    /// The evidence does not yet decide an unknown outcome.
    #[error("the outcome stays unknown: the recovery evidence is pending ({detail})")]
    RecoveryEvidencePending {
        /// What is missing, as a stable label.
        detail: &'static str,
    },

    /// The two recovery endpoints contradict each other, so the outcome stays
    /// unknown.
    #[error("the outcome stays unknown: the recovery endpoints disagree ({detail})")]
    RecoveryEndpointDisagreement {
        /// How they differ, as a stable label.
        detail: &'static str,
    },

    /// The last attempt is not proven to be absent from the ledger.
    ///
    /// Until the proof is recorded, a second attempt could pay twice.
    #[error(
        "the operation may not retry: its last attempt has no committed and projected \
         non-inclusion proof"
    )]
    RecoveryRetryRefused,
}

impl SubmissionError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SequenceNumberStale => "submission.sequence_number_stale",
            Self::TxMalformed { .. } => "submission.tx_malformed",
            Self::TxAlreadySubmitted { .. } => "submission.tx_already_submitted",
            Self::TxTimeout { .. } => "submission.tx_timeout",
            Self::FeeBumpInnerRejected { .. } => "submission.feebump_inner_rejected",
            Self::AuthMismatch { .. } => "submission.auth_mismatch",
            Self::OnChainFailed { .. } => "submission.on_chain_failed",
            Self::RecordUnavailable { .. } | Self::ReceiptStoreUnreadable { .. } => {
                "submission.record_unavailable"
            }
            Self::SettlementUnverifiable => "submission.settlement_unverifiable",
            Self::HashMismatch { .. } => "submission.hash_mismatch",
            Self::IntentRecordUnavailable { .. } => "submission.intent_record_unavailable",
            Self::IntentBindingMismatch { .. } => "submission.intent_binding_mismatch",
            Self::OperationCapacity { .. } => "operation.capacity",
            Self::OperationAttemptOpen => "operation.attempt_open",
            Self::OperationAttemptLimit => "operation.attempt_limit",
            Self::RecoveryEvidencePending { .. } => "recovery.evidence_pending",
            Self::RecoveryEndpointDisagreement { .. } => "recovery.endpoint_disagreement",
            Self::RecoveryRetryRefused => "recovery.retry_refused",
        }
    }
}

/// A state that the code does not expect.
///
/// It is often a bug. Some producers also use it for a condition that the
/// operator can correct, so read `detail`. Never put a secret there.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InternalError {
    /// A rule of the code itself is broken.
    #[error("internal invariant violated: {detail}")]
    InvariantViolated {
        /// The broken rule.
        detail: String,
    },

    /// The wallet met a state that has no variant of its own.
    #[error("unexpected internal state: {detail}")]
    UnexpectedState {
        /// The state.
        detail: String,
    },

    /// A value cannot be written as JSON.
    #[error("JSON serialisation failed")]
    SerialisationFailed {
        /// The error of `serde_json`.
        #[from]
        source: serde_json::Error,
    },
}

impl InternalError {
    /// The stable wire code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvariantViolated { .. } => "internal.invariant_violated",
            Self::UnexpectedState { .. } => "internal.unexpected_state",
            Self::SerialisationFailed { .. } => "internal.serialisation_failed",
        }
    }
}

/// A failure of an adapter, which connects the wallet to one DeFi protocol.
///
/// The type is in this crate so that `stellar-agent-smart-account` can convert
/// a failed submission without a dependency on the DeFi crates.
///
/// The code that builds an error must redact it: strkeys to the first and last
/// five characters, WASM hashes to eight hex digits, URLs to host and port.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DefiAdapterError {
    /// The error followed a signed request, whose identifiers a retry needs.
    #[error("{}. {}", .0, signed_retry(.1.ledger))]
    AfterSignedRequest(Box<Self>, SignedRequest),
    /// The arguments are not valid.
    #[error("invalid adapter arguments: {reason}")]
    InvalidArguments {
        /// What is wrong.
        reason: String,
    },
    /// A request to an endpoint failed.
    #[error("adapter network error: {reason}")]
    Network {
        /// The cause.
        reason: String,
    },
    /// The deployed contract is not the one that the wallet expects. Nothing was
    /// signed.
    #[error("adapter pin verification failed: {reason}")]
    PinFailed {
        /// The difference.
        reason: String,
    },
    /// The outcome of the submission is unknown, or the wallet could not record it
    /// and did not send.
    ///
    /// A caller reports `wire_code` unchanged and settles the transaction by its
    /// hash.
    #[error("{message}")]
    SubmissionUnresolved {
        /// The `submission.*` code.
        wire_code: &'static str,
        /// The text of the submission layer.
        message: String,
        /// The full transaction hash, if there is one.
        tx_hash: Option<String>,
        /// The full envelope hash, which names the submission record.
        envelope_hash: Option<String>,
        /// The time limit in seconds, when the confirmation did not come in time.
        timeout_seconds: Option<u64>,
    },
    /// The policy of the operator refuses the operation.
    ///
    /// A caller reports the `policy.deny.*` code of the reason, so that an agent
    /// does not take a limit for a network failure.
    #[error("this operation was denied by operator policy ({})", reason.wire_code())]
    PolicyDenied {
        /// The rule that refused.
        reason: Box<crate::policy::DenyReason>,
    },
    /// A check before or during signing refused. No transaction was sent.
    ///
    /// A signature may already exist and be usable outside the wallet. Its amount
    /// then still counts against the limits.
    #[error("{message}")]
    SigningRefusal {
        /// The stable code of the refusal.
        wire_code: &'static str,
        /// The text for the operator, without text from the endpoint.
        message: String,
    },
    /// The write is meant for mainnet or would reach it. No transaction was sent.
    ///
    /// It has the code of [`NetworkError::MainnetWriteForbidden`].
    #[error("this mainnet write is structurally refused")]
    MainnetWriteForbidden,
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_agent_test_support::assert_no_secret_bytes;

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// Asserts that a rendered message does not contain any of the
    /// compile-time secret-marker strings that must never appear in user-facing
    /// error output.
    fn assert_no_compile_time_secret_markers(msg: &str) {
        assert!(
            !msg.contains("expose_secret"),
            "message contains 'expose_secret': {msg}"
        );
        assert!(
            !msg.contains("SecretBox"),
            "message contains 'SecretBox': {msg}"
        );
    }

    fn serde_json_error_fixture() -> serde_json::Error {
        serde_json::Error::io(std::io::Error::other("fixture JSON error"))
    }

    macro_rules! assert_code_round_trips {
        ($cases:expr) => {
            for (variant, expected_code) in $cases {
                let code = variant.code();
                assert_eq!(code, *expected_code, "code mismatch for {variant:?}");
            }
        };
    }

    // ── Validation errors ────────────────────────────────────────────────────

    /// Code, category, and Display round-trip for `ValidationError` variants
    /// (`StatusSelectors` and `OperationUnknown` are covered in
    /// `operation_codes_round_trip`).
    #[test]
    fn validation_code_round_trip() {
        assert_eq!(AUDIT_OUTBOX_QUEUED, "audit.outbox_queued");
        let cases: Vec<(ValidationError, &'static str)> = vec![
            (
                ValidationError::SacPayment(crate::sac_payment::SacPaymentError::FeeExceeded),
                "validation.contract_transfer_fee_exceeded",
            ),
            (
                ValidationError::ProtectionsEnablementInvalid { binding: "profile" },
                "profile.protections_enablement_invalid",
            ),
            (
                ValidationError::ProtectedOracleRequired {
                    gap: ProtectedOracleGap::UrlMissing,
                },
                "profile.protected_oracle_required",
            ),
            (
                ValidationError::ProtectedOracleRequired {
                    gap: ProtectedOracleGap::RecordMissing,
                },
                "profile.protected_oracle_required",
            ),
            (
                ValidationError::NetworkFlagMismatch {
                    flag: "testnet".into(),
                    profile: "mainnet".into(),
                    chain: "stellar:mainnet".into(),
                },
                "profile.network_flag_mismatch",
            ),
            (
                ValidationError::AmountUnitsRequired,
                "validation.amount_units_required",
            ),
            (
                ValidationError::AmountPrecisionExceeded {
                    field: "--amount".into(),
                },
                "validation.amount_precision_exceeded",
            ),
            (
                ValidationError::MemoRequired {
                    destination: "GABCDE".to_owned(),
                },
                "validation.memo_required",
            ),
            (
                ValidationError::MemoInvalidType {
                    memo_type: "HASH (must be exactly 64 hex characters)".into(),
                },
                "validation.memo_invalid_type",
            ),
            (
                ValidationError::address_argument("address"),
                "validation.address_invalid",
            ),
            (
                ValidationError::address_check("--salt must be a 64-char lowercase hex string"),
                "validation.address_invalid",
            ),
            (
                ValidationError::AssetInvalid {
                    field: "asset".into(),
                },
                "validation.asset_invalid",
            ),
            (
                ValidationError::ProfileNotFound,
                "validation.profile_not_found",
            ),
            (
                ValidationError::AmountMalformed {
                    field: "--amount".into(),
                },
                "validation.amount_malformed",
            ),
            (
                ValidationError::AmountUnitMismatch {
                    field: "--amount".into(),
                    expected: "TST".to_owned(),
                },
                "validation.amount_malformed",
            ),
            (
                ValidationError::AmountBelowMinimum {
                    field: "--amount".into(),
                    minimum_stroops: 1,
                },
                "validation.amount_malformed",
            ),
            (
                ValidationError::AmountOutOfRange {
                    field: "--amount".into(),
                },
                "validation.amount_out_of_range",
            ),
            (
                ValidationError::OutputFormatInvalid,
                "validation.output_format_invalid",
            ),
            (
                ValidationError::MemoMutuallyExclusive,
                "validation.memo_mutually_exclusive",
            ),
            (
                ValidationError::MemoControlCharacter {
                    code_point: "U+001B".to_owned(),
                },
                "validation.memo_control_character",
            ),
            (
                ValidationError::InvalidPluginName {
                    reason: "empty".to_owned(),
                },
                "validation.invalid_plugin_name",
            ),
            (
                ValidationError::PasskeyOnlyRuleNoDelegatedFallback {
                    credential_count: 1,
                },
                "validation.passkey_only_rule_no_delegated_fallback",
            ),
            (
                ValidationError::ContextRuleCapsExceeded {
                    kind: CapKind::Signer,
                    attempted: 16,
                    max: 15,
                },
                "validation.context_rule_caps_exceeded",
            ),
            (
                ValidationError::XdrArgumentMalformed {
                    arg: "install-param".to_owned(),
                    reason: "base64 decode failed".to_owned(),
                },
                "validation.xdr_argument_malformed",
            ),
            (
                ValidationError::SessionRuleHorizonExceeded {
                    rule_id_or_pending: None,
                    requested_horizon: 2000,
                    max_horizon: 1000,
                },
                "validation.session_rule_horizon_exceeded",
            ),
            (
                ValidationError::SessionRuleHorizonExceeded {
                    rule_id_or_pending: Some(7),
                    requested_horizon: 2000,
                    max_horizon: 1000,
                },
                "validation.session_rule_horizon_exceeded",
            ),
            (ValidationError::BundleEmpty, "validation.bundle_empty"),
            (
                ValidationError::BundleTooLarge { got: 51, max: 50 },
                "validation.bundle_too_large",
            ),
            (
                ValidationError::UnsupportedFeeMode {
                    mode: "auto".to_owned(),
                    reason: "pass an explicit stroops value".to_owned(),
                },
                "validation.unsupported_fee_mode",
            ),
            (
                ValidationError::RelayerNotImplemented,
                "validation.relayer_not_implemented",
            ),
            (
                ValidationError::ValidUntilInvalid,
                "validation.valid_until_invalid",
            ),
            (
                ValidationError::ConfigInvalid {
                    component: "ContextRuleManager",
                    reason: "invalid RPC URL".to_owned(),
                },
                "validation.config_invalid",
            ),
            (
                ValidationError::RuleNameTooLong {
                    name_len: 22,
                    max: 20,
                },
                "validation.rule_name_too_long",
            ),
            (ValidationError::AuditLogNotFound, "audit.log_not_found"),
            (
                ValidationError::ProviderAttestationInvalid {
                    name: "mainnet".into(),
                    source: crate::profile::schema::ProviderAttestationError {
                        field: "providers",
                        reason:
                            crate::profile::schema::ProviderAttestationRejection::InvalidContainer,
                    },
                },
                "validation.provider_attestation_invalid",
            ),
            (
                ValidationError::MainnetRpcUrlRequired,
                "validation.mainnet_rpc_url_required",
            ),
            (
                ValidationError::ProfileAlreadyExists,
                "validation.profile_already_exists",
            ),
            (
                ValidationError::ProfileStateNameTaken {
                    other: "a.b".to_owned(),
                },
                "validation.profile_state_name_taken",
            ),
            (ValidationError::ProfileBusy, "profile.busy"),
            (
                ValidationError::ProfileSignerAlreadyPinned,
                "profile.signer_already_pinned",
            ),
            (
                ValidationError::ProfileNonOverlayableField { field: "chain_id" },
                "profile.non_overlayable_field",
            ),
            (
                ValidationError::ProfileOverlayMayOnlyTighten {
                    field: "mcp_disabled",
                },
                "profile.non_overlayable_field",
            ),
            (
                ValidationError::ProtectedRequiresExplicitProfile {
                    name: "p".to_owned(),
                    named_by: crate::profile::ProfileNameSource::Env,
                },
                "profile.protected_requires_explicit_profile",
            ),
            (
                ValidationError::ProtectedWritesUnavailable {
                    profile: "staging".to_owned(),
                },
                "profile.protected_writes_unavailable",
            ),
            (
                ValidationError::ProfileHalted {
                    profile: "alice".to_owned(),
                    halted_at: "2026-10-31T12:00:00Z".to_owned(),
                    reason: None,
                },
                "profile.halted",
            ),
            (
                ValidationError::ProfileHaltUnreadable {
                    profile: "alice".to_owned(),
                    detail: "is a directory".to_owned(),
                },
                "profile.halt_unreadable",
            ),
            (
                ValidationError::ProfileNameMismatch {
                    detail: "the selected profile's policy_owner_key_id.service names a \
                             different profile"
                        .to_owned(),
                },
                "profile.name_mismatch",
            ),
            (
                ValidationError::ProfileKeyScopeConflict {
                    profile: "alice".to_owned(),
                    kind: "self_collision",
                    detail: "bounded finding".to_owned(),
                },
                "profile.key_scope_conflict",
            ),
            (
                ValidationError::AuditChainKeyUnavailable {
                    profile: "default".to_owned(),
                },
                "audit.chain_key_unavailable",
            ),
            (
                ValidationError::AuditWriterOpenFailed {
                    profile: "default".to_owned(),
                },
                "audit.chain_key_unavailable",
            ),
            (
                ValidationError::AuditTipAnchorMismatch {
                    profile: "default".to_owned(),
                    reason: "file is shorter than the anchor".to_owned(),
                },
                "audit.tip_anchor_mismatch",
            ),
            (
                ValidationError::AuditTipAnchorMissing {
                    profile: "default".to_owned(),
                    evidence: "an audit binding is recorded for the profile".to_owned(),
                },
                "audit.tip_anchor_missing",
            ),
            (
                ValidationError::AuditOutboxRowsMissing {
                    detail: "missing queued rows".to_owned(),
                },
                "audit.outbox_rows_missing",
            ),
            (
                ValidationError::AuditOutboxFull {
                    detail: "queue at its cap".to_owned(),
                },
                "audit.outbox_full",
            ),
            (
                ValidationError::AuditOutboxRowTooLarge {
                    detail: "row over the cap".to_owned(),
                },
                "audit.outbox_row_too_large",
            ),
            (
                ValidationError::AuditOutboxEvidenceUnusable {
                    detail: "owner rollback".to_owned(),
                },
                "audit.outbox_evidence_unusable",
            ),
            (
                ValidationError::AuditOutboxLossNotFound {
                    detail: "no queued-row loss".to_owned(),
                },
                "audit.outbox_loss_not_found",
            ),
            (
                ValidationError::AuditCarrierReplaced {
                    detail: "audit.carrier_replaced: lock replaced".to_owned(),
                },
                "audit.carrier_replaced",
            ),
            (
                ValidationError::AuditCarriersUnbound {
                    detail: "audit.carriers_unbound: bind carriers".to_owned(),
                },
                "audit.carriers_unbound",
            ),
            (
                ValidationError::AuditCarrierIdentityUnavailable {
                    detail: "audit.carrier_identity_unavailable: no file id".to_owned(),
                },
                "audit.carrier_identity_unavailable",
            ),
            (
                ValidationError::AuditCarriersBusy {
                    detail: "audit.carriers_busy: stop wallet processes".to_owned(),
                },
                "audit.carriers_busy",
            ),
            (
                ValidationError::AuditCarrierBindingIncomplete {
                    detail: "audit.carrier_binding_incomplete: rerun bind-carriers".to_owned(),
                },
                "audit.carrier_binding_incomplete",
            ),
            (
                ValidationError::AuditWriterLocked {
                    profile: "default".to_owned(),
                },
                "audit.chain_key_unavailable",
            ),
            (
                ValidationError::AuditLogUnusable {
                    profile: "default".to_owned(),
                    detail: "audit.chain_broken: broken chain".to_owned(),
                },
                "audit.chain_key_unavailable",
            ),
            (
                ValidationError::AuditReanchorNotAcknowledged {
                    profile: "default".to_owned(),
                    current: "12:3400".to_owned(),
                    proposed: "9:2600".to_owned(),
                    unfinished_row: None,
                },
                "validation.acknowledgement_required",
            ),
            (
                ValidationError::AuditUnauthenticatedTailNotAcknowledged {
                    profile: "default".to_owned(),
                    count: 2,
                },
                "validation.acknowledgement_required",
            ),
            (
                ValidationError::AuditLogBindingChanged {
                    profile: "default".to_owned(),
                },
                "audit.log_binding_changed",
            ),
            (
                ValidationError::AuditBindingChangeNotAcknowledged {
                    profile: "default".to_owned(),
                    missing: "--acknowledge-binding-change",
                },
                "validation.acknowledgement_required",
            ),
            (
                ValidationError::PolicyPinCoordinate {
                    field: "keyring_coordinate",
                },
                "validation.policy_pin_coordinate",
            ),
            (
                ValidationError::InstallationKeyCoordinate {
                    field: "attestation_key_id",
                },
                "validation.installation_key_coordinate",
            ),
            (
                ValidationError::KeyMatchesOwnerPublicKey {
                    field: "attestation_key_id",
                },
                "validation.key_matches_owner_public_key",
            ),
            (
                ValidationError::SecretEnvNotSet,
                "validation.secret_env_not_set",
            ),
            (
                ValidationError::SecretEnvInvalid,
                "validation.secret_env_invalid",
            ),
            (
                ValidationError::SignerSourceRequired {
                    detail: "no signer-source flag specified; pass --secret-env <VAR> \
                             or --sign-with-ledger"
                        .to_owned(),
                },
                "validation.signer_source_required",
            ),
            (
                ValidationError::ProtectedSecretEnvRefused,
                "validation.protected_secret_env_refused",
            ),
            (
                ValidationError::ClassicFeeCapRequired,
                "validation.classic_fee_cap_required",
            ),
            (
                ValidationError::FeeAboveCap {
                    per_op: DerivedFee::new(500, &FeeSource::Envelope),
                    cap: 400,
                    bound: FeeBound::Profile,
                    fee_source: FeeSource::Envelope,
                },
                "fees.percentile_exceeds_cap",
            ),
            (
                ValidationError::FeeTotalOverflow { op_count: 3 },
                "validation.fee_total_overflow",
            ),
            (
                ValidationError::OperationCountExceeded {
                    op_count: 101,
                    max_ops: 100,
                },
                "validation.operation_count_exceeded",
            ),
            (
                ValidationError::ResetWindowStateOwnerRequired {
                    profile: "default".to_owned(),
                },
                "profile.reset_window_state_owner_required",
            ),
            (
                ValidationError::ResetWindowStateOwnerMismatch {
                    profile: "default".to_owned(),
                    derived: "derived".to_owned(),
                    pinned: "pinned".to_owned(),
                },
                "profile.reset_window_state_owner_mismatch",
            ),
            (
                ValidationError::ResetWindowStateSignatureInvalid {
                    profile: "default".to_owned(),
                },
                "profile.reset_window_state_signature_invalid",
            ),
            (
                ValidationError::ResetWindowStateNewerVersion {
                    profile: "default".to_owned(),
                },
                "profile.reset_window_state_newer_version",
            ),
            (
                ValidationError::WindowStateUnverifiable {
                    profile: "default".to_owned(),
                    defect: "hmac_invalid",
                },
                "policy.window_state_unverifiable",
            ),
            (
                ValidationError::ResetWindowStateOpenAuthorizations {
                    profile: "default".to_owned(),
                    open: 2,
                },
                "profile.reset_window_state_open_authorizations",
            ),
            (
                ValidationError::WindowChainMismatch,
                "policy.window_chain_mismatch",
            ),
            (
                ValidationError::WindowChainUnverifiable,
                "policy.window_chain_unverifiable",
            ),
            (
                ValidationError::StartingBalanceBelowReserve {
                    minimum: crate::StellarAmount::from_stroops(10_000_000),
                },
                "validation.starting_balance_below_reserve",
            ),
            (
                ValidationError::BusinessIdRequired,
                "validation.business_id_required",
            ),
            (
                ValidationError::BusinessIdInvalid,
                "validation.business_id_invalid",
            ),
            (
                ValidationError::OperationBusinessIdConflict,
                "operation.business_id_conflict",
            ),
            (
                ValidationError::OperationBusinessIdMismatch,
                "operation.business_id_mismatch",
            ),
            (
                ValidationError::ResetOperationsOpen { open: 2 },
                "reset.operations_open",
            ),
            (
                ValidationError::TotalEpochUnavailable {
                    detail: "absent".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (ValidationError::TotalEpochStale, "policy.total_epoch_stale"),
            (
                ValidationError::TotalEpochRetired,
                "policy.total_epoch_retired",
            ),
            (
                ValidationError::UnlistedApprovalRequired,
                "policy.approval_required",
            ),
            (
                ValidationError::AccountingOverflow,
                "policy.accounting_overflow",
            ),
            (
                ValidationError::AccountingInvalid,
                "policy.accounting_invalid",
            ),
            (
                ValidationError::ResetApprovalsPending { pending: 2 },
                "reset.approvals_pending",
            ),
            (
                ValidationError::AuditAppendFailed {
                    detail: "the log is full".to_owned(),
                },
                "audit.append_failed",
            ),
        ];

        for (variant, expected_code) in cases {
            let expected_display = variant.to_string();
            let wallet_err = WalletError::Validation(variant);
            assert_eq!(
                wallet_err.code(),
                expected_code,
                "code mismatch for variant {wallet_err:?}",
            );
            assert_eq!(wallet_err.category(), ErrorCategory::Validation);
            assert_eq!(wallet_err.to_string(), expected_display);
        }
        assert_eq!(
            ValidationError::TotalEpochRetired.to_string(),
            "the spending window cannot account for total-budget debits recorded by an earlier \
             build; the owner signs and installs a new policy"
        );
    }

    /// A fee the caller or the profile chose stays out of `FeeAboveCap`
    /// renderings; a derived fee stays in the diagnostic.
    #[test]
    fn chosen_fees_stay_out_of_cap_refusals() {
        for fee_source in [
            FeeSource::Explicit,
            FeeSource::ExplicitArgument { argument: "fee" },
            FeeSource::ProfileDefault,
        ] {
            let per_op = DerivedFee::new(424_242, &fee_source);
            assert_eq!(per_op.stroops(), None, "{fee_source:?}");
            let error = ValidationError::FeeAboveCap {
                per_op,
                cap: 100,
                bound: FeeBound::Profile,
                fee_source,
            };
            stellar_agent_test_support::rejected_value::assert_no_marker(&error, "424242");
        }
        let derived = ValidationError::FeeAboveCap {
            per_op: DerivedFee::new(424_242, &FeeSource::Envelope),
            cap: 100,
            bound: FeeBound::Profile,
            fee_source: FeeSource::Envelope,
        };
        assert!(derived.to_string().contains("424242"), "{derived}");
    }

    /// Each fee source names its own remedy, and the mainnet and overflow
    /// refusals carry their fixed texts.
    #[test]
    fn fee_cap_texts_name_the_fee_source() {
        let text = |fee_source: FeeSource| {
            ValidationError::FeeAboveCap {
                per_op: DerivedFee::new(500, &fee_source),
                cap: 400,
                bound: FeeBound::Profile,
                fee_source,
            }
            .to_string()
        };
        assert_eq!(
            text(FeeSource::Selected {
                percentile: "p95".to_owned()
            }),
            "auto-selected per-operation fee 500 stroops (percentile p95) exceeds the profile \
             cap of 400 stroops; raise classic_max_fee_per_op_stroops or accept a lower fee \
             percentile"
        );
        assert_eq!(
            text(FeeSource::Explicit),
            "--fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower --fee or raise classic_max_fee_per_op_stroops."
        );
        assert_eq!(
            text(FeeSource::ExplicitArgument { argument: "fee" }),
            "fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower fee or raise classic_max_fee_per_op_stroops."
        );
        assert_eq!(
            text(FeeSource::ProfileDefault),
            "classic_fee_per_op_stroops must not exceed classic_max_fee_per_op_stroops; lower \
             classic_fee_per_op_stroops or raise classic_max_fee_per_op_stroops."
        );
        assert_eq!(
            text(FeeSource::CommandDefault),
            "the default per-operation fee 500 stroops exceeds the profile cap of 400 stroops; \
             pass an explicit fee within the cap or raise classic_max_fee_per_op_stroops"
        );
        assert_eq!(
            text(FeeSource::Envelope),
            "the envelope's per-operation fee 500 stroops exceeds the profile cap of 400 \
             stroops; prepare the transaction again with a fee within the cap"
        );
        assert_eq!(
            ValidationError::ClassicFeeCapRequired.to_string(),
            "the protected profile lacks a required classic per-operation fee cap; set \
             classic_max_fee_per_op_stroops in the profile file and in the signed policy"
        );
        assert_eq!(
            ValidationError::FeeTotalOverflow { op_count: 57 }.to_string(),
            "classic_fee_per_op_stroops multiplied by the operation count must fit in u32; lower \
             classic_fee_per_op_stroops."
        );
    }

    /// Every other bound names its own cap and its own remedy, whatever the
    /// source of the fee.
    #[test]
    fn fee_cap_texts_name_the_bound_that_decided() {
        let sources = [
            (
                FeeSource::Selected {
                    percentile: "p95".to_owned(),
                },
                "auto-selected per-operation fee 500 stroops (percentile p95) exceeds {cap}; \
                 {remedy} or accept a lower fee percentile",
            ),
            (
                FeeSource::Explicit,
                "--fee must be a per-operation stroop amount within {cap}; lower --fee or \
                 {remedy}.",
            ),
            (
                FeeSource::ExplicitArgument { argument: "fee" },
                "fee must be a per-operation stroop amount within {cap}; lower fee or {remedy}.",
            ),
            (
                FeeSource::ProfileDefault,
                "classic_fee_per_op_stroops must not exceed {cap}; lower \
                 classic_fee_per_op_stroops or {remedy}.",
            ),
            (
                FeeSource::CommandDefault,
                "the default per-operation fee 500 stroops exceeds {cap}; pass an explicit fee \
                 within the cap or {remedy}",
            ),
            (
                FeeSource::Envelope,
                "the envelope's per-operation fee 500 stroops exceeds {cap}; prepare the \
                 transaction again with a fee within the cap or {remedy}",
            ),
        ];
        let bounds = [
            (
                FeeBound::SignedPolicy,
                "the signed policy's cap of 400 stroops",
                "have the owner sign a policy with a higher classic_max_fee_per_op_stroops",
            ),
            (
                FeeBound::Both,
                "the cap of 400 stroops in the profile and in the signed policy",
                "have the owner raise classic_max_fee_per_op_stroops in the profile file and in a \
                 newly signed policy",
            ),
            (
                FeeBound::ApprovedRequest,
                "the 400 stroops of the approved request",
                "prepare the request again and have the owner approve it",
            ),
        ];
        for (fee_source, template) in sources {
            for (bound, cap, remedy) in bounds {
                let template =
                    if (&fee_source, bound) == (&FeeSource::Envelope, FeeBound::ApprovedRequest) {
                        "the envelope's per-operation fee 500 stroops exceeds {cap}; {remedy}"
                    } else {
                        template
                    };
                let error = ValidationError::FeeAboveCap {
                    per_op: DerivedFee::new(500, &fee_source),
                    cap: 400,
                    bound,
                    fee_source: fee_source.clone(),
                };
                assert_eq!(
                    error.to_string(),
                    template.replace("{cap}", cap).replace("{remedy}", remedy)
                );
            }
        }
    }

    #[test]
    fn signed_retry_requires_expiration_and_an_account_check() {
        assert_eq!(
            signed_retry(None),
            "A signed object left the wallet, so check the operation or receipt status before retrying. If neither is available, retry only after the signature has expired and the account shows that nothing happened."
        );
        assert_eq!(
            signed_retry(Some(456)),
            "A signed object left the wallet, so check the operation or receipt status before retrying. If neither is available, retry only after the signature has expired (ledger 456) and the account shows that nothing happened."
        );
    }

    /// Details that are not an object stay beside the identifiers of a signed
    /// request, and a request without identifiers changes nothing.
    #[test]
    fn signed_request_details_keep_a_value_that_is_no_object() {
        use serde_json::json;
        let request = SignedRequest {
            ledger: Some(7),
            tx_hash: None,
            envelope_hash: Some("ab".to_owned()),
        };
        for (before, after) in [
            (None, json!({})),
            (Some(json!(null)), json!({})),
            (Some(json!({ "tx_hash": "cd" })), json!({ "tx_hash": "cd" })),
            (Some(json!("scalar")), json!({ "detail": "scalar" })),
            (Some(json!([1, 2])), json!({ "detail": [1, 2] })),
        ] {
            let mut unchanged = before.clone();
            SignedRequest::default().add_details(&mut unchanged);
            assert_eq!(unchanged, before);

            let mut expected = after;
            expected["signature_expiration_ledger"] = json!(7);
            expected["envelope_hash"] = json!("ab");
            let mut details = before;
            request.add_details(&mut details);
            assert_eq!(details, Some(expected));
        }
    }

    // ── Network errors ───────────────────────────────────────────────────────

    /// The missing-threshold remedy names the signed table for protected profiles and
    /// the profile table for other profiles.
    #[test]
    #[allow(clippy::expect_used, reason = "test assertion")]
    fn missing_threshold_remedy_names_the_table_by_protection() {
        let asset = crate::asset_id::CanonicalAsset::contract(
            &stellar_strkey::Contract([3; 32]).to_string(),
        )
        .expect("a contract address");
        assert_eq!(
            WitnessUnavailableReason::NoThresholdForAsset {
                asset: asset.clone()
            }
            .to_string(),
            format!(
                "cross-check unavailable: no cross-check threshold applies to asset '{asset}'; \
                 for a protected profile the owner adds \"{asset}\" = \"1\" under \
                 cross_check_thresholds in the [protections] or [mainnet] table of the policy \
                 and signs the policy again; \
                 for any other profile add it to the [cross_check_thresholds] table of the \
                 profile file"
            )
        );
    }

    fn witness_errors() -> Vec<NetworkError> {
        use crate::cross_check::{WitnessEntry, WitnessField};
        let authority = crate::redact::redact_url_authority(
            "https://user:credential-marker@oracle.example:8443/private-path?token=secret-marker",
        );
        assert_eq!(authority, "https://oracle.example:8443");
        vec![
            WitnessUnavailableReason::OracleNotConfigured,
            WitnessUnavailableReason::NoThresholdForAsset {
                asset: crate::asset_id::CanonicalAsset::Native,
            },
            WitnessUnavailableReason::ClientConstruction {
                authority: authority.clone(),
            },
            WitnessUnavailableReason::IdentityNetworkMismatch {
                authority: authority.clone(),
            },
            WitnessUnavailableReason::IdentityUnavailable {
                authority: authority.clone(),
            },
            WitnessUnavailableReason::IdentityProtocolUnsupported {
                authority: authority.clone(),
            },
            WitnessUnavailableReason::DeadlineExhausted {
                authority: authority.clone(),
                seconds: 15,
            },
            WitnessUnavailableReason::Transport {
                authority: authority.clone(),
                attempts: 3,
            },
            WitnessUnavailableReason::InvalidAnswer { authority },
            WitnessUnavailableReason::EnvelopeMismatch { part: "sequence" },
        ]
        .into_iter()
        .map(|reason| NetworkError::WitnessUnavailable { reason })
        .chain([NetworkError::WitnessDivergence {
            entry: WitnessEntry::SourceAccount,
            field: WitnessField::Sequence,
            sequence_delta: Some(5),
        }])
        .collect()
    }

    #[test]
    fn network_code_round_trip() {
        for error in witness_errors() {
            let expected = if matches!(error, NetworkError::WitnessDivergence { .. }) {
                "simulation.divergence"
            } else {
                "network.witness_unavailable"
            };
            assert_eq!(error.code(), expected);
            assert_eq!(WalletError::Network(error).code(), expected);
        }
        let cases: &[(NetworkError, &'static str)] = &[
            (
                NetworkError::RpcTimeout {
                    url: "https://rpc.example.com".to_owned(),
                    timeout_secs: 30,
                },
                "network.rpc_timeout",
            ),
            (
                NetworkError::RpcUnreachable {
                    url: "https://rpc.example.com".to_owned(),
                    reason: "connection refused".to_owned(),
                },
                "network.rpc_unreachable",
            ),
            (
                NetworkError::FriendbotMainnetForbidden,
                "network.friendbot_mainnet_forbidden",
            ),
            (
                NetworkError::AccountNotFound {
                    account_id: "GABCDE".to_owned(),
                },
                "network.account_not_found",
            ),
            (
                NetworkError::MainnetWriteForbidden,
                "network.mainnet_write_forbidden",
            ),
            (
                NetworkError::ProtectedWriteRefused,
                "network.protected_write_refused",
            ),
            (
                NetworkError::ProtectedAuthorizationRefused,
                "network.protected_authorization_refused",
            ),
            (
                NetworkError::ProtectedKeyringBackendUnsupported {
                    backend: "headless-env",
                },
                "network.protected_keyring_backend_unsupported",
            ),
            (
                NetworkError::HorizonUnavailable { status: 503 },
                "network.horizon_unavailable",
            ),
            (
                NetworkError::EndpointNetworkMismatch {
                    expected: crate::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
                    server: ReportedPassphrase::from_reported("Some Private Network ; 2026"),
                },
                "network.endpoint_network_mismatch",
            ),
            (
                NetworkError::EndpointIdentityUnavailable {
                    url: "https://rpc.example.com".to_owned(),
                },
                "network.endpoint_identity_unavailable",
            ),
            (
                NetworkError::EndpointNotReady {
                    reason: "endpoint reports status \"catching up\"".to_owned(),
                },
                "network.endpoint_not_ready",
            ),
            (
                NetworkError::PreSendTimeout {
                    read: "endpoint identity probe".to_owned(),
                    budget_secs: 30,
                },
                "network.pre_send_timeout",
            ),
            (
                NetworkError::UnsupportedProtocolVersion {
                    protocol_version: 31,
                    supported_min: 28,
                    supported_max: 30,
                },
                "network.unsupported_protocol_version",
            ),
            (
                NetworkError::EnvelopeSignedForMainnet,
                "network.envelope_signed_for_mainnet",
            ),
            (
                NetworkError::EnvelopeSignatureUnverifiable,
                "network.envelope_signature_unverifiable",
            ),
            (
                NetworkError::EnvelopeUnsigned {
                    missing: MissingSignatures::Transaction,
                },
                "network.envelope_unsigned",
            ),
            (
                NetworkError::FriendbotAccountAlreadyFunded {
                    account_id: "GABCDE".to_owned(),
                },
                "network.friendbot_account_already_funded",
            ),
            (
                NetworkError::RpcCredentialInvalid {
                    entry: "stellar-agent-rpc-p/primary".to_owned(),
                    reason: crate::profile::schema::RpcCredentialDefect::TooLong,
                },
                "network.rpc_credential_refused",
            ),
            (
                NetworkError::RpcCredentialUnusable {
                    reason: crate::profile::schema::RpcCredentialDefect::Userinfo,
                },
                "network.rpc_credential_refused",
            ),
            (
                NetworkError::RpcCredentialRejected {
                    url: "https://rpc.example.com".to_owned(),
                    status: 401,
                },
                "network.rpc_credential_refused",
            ),
        ];

        assert_code_round_trips!(cases);
    }

    /// Each credential refusal names its entry, or the endpoint authority and
    /// status, the defect, and the repair, and nothing else.
    #[test]
    fn rpc_credential_refusals_render_the_defect_and_the_repair() {
        use crate::profile::schema::RpcCredentialDefect as Defect;
        for (reason, text) in [
            (Defect::Empty, "is empty"),
            (Defect::TooLong, "is longer than 1024 bytes"),
            (Defect::ControlCharacter, "holds a control character"),
            (Defect::DotSegment, "is only dots, which a URL path drops"),
        ] {
            let error = NetworkError::RpcCredentialInvalid {
                entry: "stellar-agent-rpc-p/oracle".to_owned(),
                reason,
            };
            assert_eq!(
                error.to_string(),
                format!(
                    "the RPC credential in keyring entry 'stellar-agent-rpc-p/oracle' {text}; \
                     store the provider's key, at most 1024 bytes, without control characters \
                     and not `.` or `..` in a path, with `stellar-agent profile \
                     enroll-rpc-credential --profile NAME --role ROLE --force`"
                )
            );
        }
        for (reason, text) in [
            (Defect::Empty, "is empty"),
            (Defect::TooLong, "is longer than 1024 bytes"),
            (Defect::ControlCharacter, "holds a control character"),
            (Defect::DotSegment, "is only dots, which a URL path drops"),
            (Defect::Placement, "names an invalid placement"),
            (
                Defect::Userinfo,
                "would travel with a username or password in the URL",
            ),
        ] {
            assert_eq!(
                NetworkError::RpcCredentialUnusable { reason }.to_string(),
                format!(
                    "the RPC credential {text}, so it cannot be sent; correct the stored value \
                     with `stellar-agent profile enroll-rpc-credential --profile NAME --role \
                     ROLE --force`, or the placement or \
                     the endpoint URL in the profile file"
                )
            );
        }
        assert_eq!(
            NetworkError::RpcCredentialRejected {
                url: "https://rpc.example.com:8443".to_owned(),
                status: 403,
            }
            .to_string(),
            "RPC endpoint 'https://rpc.example.com:8443' answered a request \
             with HTTP 403; check the credential the profile configures for this \
             endpoint"
        );
    }

    // ── Auth errors ──────────────────────────────────────────────────────────

    #[test]
    fn keyring_platform_error_display_uses_safe_detail() {
        let error = AuthError::KeyringPlatformError {
            detail: "write headless-env: credential store access denied".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "keyring operation failed: write headless-env: credential store access denied"
        );
    }

    #[test]
    fn auth_code_round_trip() {
        let cases: &[(AuthError, &'static str)] = &[
            (
                AuthError::EnrolledSignerUnpinned {
                    profile: "mainnet".into(),
                    reason: "placeholder",
                },
                "auth.enrolled_signer_unpinned",
            ),
            (
                AuthError::EnrolledSignerMismatch {
                    profile: "mainnet".into(),
                    enrolled: "A".into(),
                    derived: "B".into(),
                },
                "auth.enrolled_signer_mismatch",
            ),
            (
                AuthError::EnrolledIdentityUnusable {
                    profile: "mainnet".into(),
                    reason: "missing",
                    enrolled: None,
                    source_flag: None,
                },
                "auth.enrolled_identity_unusable",
            ),
            (AuthError::KeyringLocked, "auth.keyring_locked"),
            (
                AuthError::KeyringPlatformError {
                    detail: "write unknown credential store: credential store operation failed"
                        .to_owned(),
                },
                "auth.keyring_platform_error",
            ),
            (
                AuthError::KeyringInteractiveSessionRequired,
                "auth.keyring_interactive_session_required",
            ),
            (
                AuthError::KeyringNotFound {
                    cause: crate::error::KeyringMissingCause::MissingEntry,
                },
                "auth.keyring_not_found",
            ),
            (
                AuthError::KeyringConfigInvalid {
                    detail: "unknown backend".to_owned(),
                },
                "auth.keyring_config_invalid",
            ),
            (AuthError::HardwareUserRefused, "auth.hardware_user_refused"),
            (
                AuthError::SignerKeyMismatch {
                    what: "--source",
                    expected: "GABC".to_owned(),
                    got: "GDEF".to_owned(),
                },
                "auth.signer_key_mismatch",
            ),
            (
                AuthError::SignerKindMismatch {
                    signer_kind: "software",
                    requested_primitive: "sign_webauthn_assertion",
                },
                "auth.signer_kind_mismatch",
            ),
        ];

        assert_code_round_trips!(cases);
    }

    #[test]
    fn enrolled_identity_unusable_formats_mismatch_with_address() {
        let address = "GAQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCB5Q";
        for reason in ["public_key_mismatch", "fee_source_mismatch"] {
            for (source_flag, tail) in [
                (None, "pass it as the source"),
                (Some("--from"), "pass it as the source with `--from`"),
                (Some("--sponsor"), "pass it as the source with `--sponsor`"),
            ] {
                let with_addr = AuthError::EnrolledIdentityUnusable {
                    profile: "ops".into(),
                    reason,
                    enrolled: Some(address.into()),
                    source_flag,
                };
                assert_eq!(with_addr.code(), "auth.enrolled_identity_unusable");
                let msg = with_addr.to_string();
                assert!(msg.contains(reason), "{msg}");
                assert!(msg.contains(address), "{msg}");
                assert!(msg.ends_with(tail), "{msg}");
                assert!(!msg.contains("--repair-identity"), "{msg}");
                assert!(!msg.contains("bind-signer"), "{msg}");
            }
        }
    }

    #[test]
    fn enrolled_identity_unusable_formats_mismatch_without_address() {
        for reason in ["public_key_mismatch", "fee_source_mismatch"] {
            let without_addr = AuthError::EnrolledIdentityUnusable {
                profile: "ops".into(),
                reason,
                enrolled: None,
                source_flag: None,
            };
            let fallback_msg = without_addr.to_string();
            assert!(fallback_msg.contains(reason), "{fallback_msg}");
            assert!(
                fallback_msg.contains("pass the profile's enrolled signer as the source"),
                "{fallback_msg}"
            );
            assert!(
                !fallback_msg.contains("--repair-identity"),
                "{fallback_msg}"
            );
            assert!(!fallback_msg.contains("bind-signer"), "{fallback_msg}");
        }
    }

    #[test]
    fn enrolled_signer_unpinned_prints_the_command_with_its_required_option() {
        for (reason, message) in [
            (
                "malformed",
                "profile `ops` has a malformed `mcp_signer_default.account`; correct the profile \
                 file, then run `stellar-agent profile enroll-signer --profile ops --secret-env \
                 PAYMENT_KEY`",
            ),
            (
                "placeholder",
                "profile `ops` has no enrolled signer identity; run `stellar-agent profile \
                 enroll-signer --profile ops --secret-env PAYMENT_KEY` first",
            ),
        ] {
            let error = AuthError::EnrolledSignerUnpinned {
                profile: "ops".to_owned(),
                reason,
            };
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn enrolled_identity_unusable_formats_repair_identity_reasons() {
        for reason in [
            "missing",
            "malformed",
            "unsupported_version",
            "malformed_key",
            "unsupported_role",
        ] {
            let err = AuthError::EnrolledIdentityUnusable {
                profile: "ops".into(),
                reason,
                enrolled: None,
                source_flag: None,
            };
            let msg = err.to_string();
            assert!(msg.contains(reason), "{msg}");
            assert!(
                msg.contains("stellar-agent profile enroll-signer --profile ops --repair-identity"),
                "{msg}"
            );
            assert!(!msg.contains("bind-signer"), "{msg}");
        }
    }

    #[test]
    fn enrolled_identity_unusable_formats_bind_signer_reasons() {
        for reason in ["unbound", "owner_mismatch", "binding_signature_invalid"] {
            let err = AuthError::EnrolledIdentityUnusable {
                profile: "ops".into(),
                reason,
                enrolled: None,
                source_flag: None,
            };
            let msg = err.to_string();
            assert!(msg.contains(reason), "{msg}");
            assert!(!msg.contains("on mainnet"), "{msg}");
            assert!(!msg.contains("unavailable"), "{msg}");
            assert!(
                msg.contains(
                    "stellar-agent profile bind-signer --profile ops --owner-secret-env OWNER_KEY"
                ),
                "{msg}"
            );
            assert!(!msg.contains("--repair-identity"), "{msg}");
        }
    }

    #[test]
    fn protected_secret_env_refused_is_chain_and_flag_neutral() {
        let err = WalletError::Validation(ValidationError::ProtectedSecretEnvRefused);
        assert_eq!(err.code(), "validation.protected_secret_env_refused");
        assert_eq!(
            err.to_string(),
            "runtime signing for a profile with mainnet protections does not read a seed from the environment"
        );
    }

    #[test]
    fn enrolled_identity_unusable_formats_other_reasons_without_commands() {
        for reason in [
            "disk_disagreement",
            "pin_mismatch",
            "bound_elsewhere",
            "owner_required",
        ] {
            let err = AuthError::EnrolledIdentityUnusable {
                profile: "ops".into(),
                reason,
                enrolled: None,
                source_flag: None,
            };
            let msg = err.to_string();
            assert!(msg.contains(reason), "{msg}");
            if reason == "disk_disagreement" {
                assert_eq!(err.code(), "auth.enrolled_identity_unusable");
                assert!(
                    msg.ends_with(
                        "the saved profile names another signer than the loaded one: \
                    restart the MCP server, and remove any setting that overrides the signer"
                    ),
                    "{msg}"
                );
            }
            assert!(!msg.contains("--repair-identity"), "{msg}");
            assert!(!msg.contains("bind-signer"), "{msg}");
        }
    }

    /// Short transaction hashes (at most 16 characters) in `SubmissionError::TxTimeout`
    /// stay unredacted and the message names the recovery.
    #[test]
    fn tx_timeout_short_hash_is_unredacted_and_names_recovery() {
        let e = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: "aabb1122ccddeeff".to_owned(),
            seconds: 60,
        });
        assert_eq!(e.code(), "submission.tx_timeout");
        // short hash (≤16 chars) is not redacted.
        assert!(e.message().contains("aabb1122ccddeeff"));
        // The message names the recovery, so an agent reading only the text
        // settles the hash instead of resubmitting.
        assert_eq!(
            e.message(),
            "transaction 'aabb1122ccddeeff' was not confirmed within 60s; its outcome is \
             unknown: settle it by its transaction hash and do not resubmit"
        );
    }

    /// The mismatch message names each comparison context.
    #[test]
    fn signer_key_mismatch_message_names_each_context() {
        let cases: [(&'static str, &str, &str, &str); 6] = [
            (
                "--source",
                "GABC123",
                "GDEF456",
                "signing key public key 'GDEF456' does not match --source 'GABC123'",
            ),
            (
                "--sponsor",
                "GABC123",
                "GDEF456",
                "signing key public key 'GDEF456' does not match --sponsor 'GABC123'",
            ),
            (
                "--expect-rule-signer",
                "aabb",
                "ccdd",
                "signing key public key 'ccdd' does not match --expect-rule-signer 'aabb'",
            ),
            (
                "the expected signing account",
                "GABC123",
                "GDEF456",
                "signing key public key 'GDEF456' does not match the expected signing account \
                 'GABC123'",
            ),
            (
                "the cached signing public key",
                "GABC123",
                "GDEF456",
                "signing key public key 'GDEF456' does not match the cached signing public key \
                 'GABC123'",
            ),
            (
                "the keyring entry's account",
                "a G-strkey",
                "invalid public account",
                "signing key public key 'invalid public account' does not match the keyring \
                 entry's account 'a G-strkey'",
            ),
        ];
        for (what, expected, got, message) in cases {
            let e = WalletError::Auth(AuthError::SignerKeyMismatch {
                what,
                expected: expected.to_owned(),
                got: got.to_owned(),
            });
            assert_eq!(e.code(), "auth.signer_key_mismatch");
            assert_eq!(e.message(), message, "context {what}");
        }
    }

    // ── WalletState errors ───────────────────────────────────────────────────

    #[test]
    fn wallet_state_code_round_trip() {
        let cases: &[(WalletStateError, &'static str)] = &[
            (
                WalletStateError::HardwareNotFound,
                "wallet_state.hardware_not_found",
            ),
            (
                WalletStateError::HardwareTimeout,
                "wallet_state.hardware_timeout",
            ),
            (
                WalletStateError::HardwareWrongApp {
                    expected: "Stellar".to_owned(),
                    got: "Ethereum".to_owned(),
                },
                "wallet_state.hardware_wrong_app",
            ),
            (
                WalletStateError::HardwareBlindSigningDisabled,
                "wallet_state.hardware_blind_signing_disabled",
            ),
            (
                WalletStateError::KeyringCorrupted {
                    detail: "checksum mismatch".to_owned(),
                },
                "wallet_state.keyring_corrupted",
            ),
            (
                WalletStateError::UnlockFailed {
                    detail: "invalid TTL 601s: TTL exceeds the maximum".to_owned(),
                },
                "wallet_state.unlock_failed",
            ),
            (
                WalletStateError::ClockError {
                    detail: "system clock is before UNIX_EPOCH".to_owned(),
                },
                "wallet.clock_error",
            ),
        ];

        assert_code_round_trips!(cases);
    }

    // ── Protocol errors ──────────────────────────────────────────────────────

    #[test]
    fn protocol_code_round_trip() {
        let cases: &[(ProtocolError, &'static str)] = &[(
            ProtocolError::XdrCodecFailed {
                detail: "unexpected discriminant".to_owned(),
            },
            "protocol.xdr_codec_failed",
        )];

        assert_code_round_trips!(cases);

        let wallet_err = WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: "unexpected discriminant".to_owned(),
        });
        assert_eq!(wallet_err.category(), ErrorCategory::Protocol);
    }

    // ── Ledger errors ────────────────────────────────────────────────────────

    #[test]
    fn ledger_code_round_trip() {
        let cases: &[(LedgerError, &'static str)] = &[
            (
                LedgerError::InsufficientBalance {
                    asset: "XLM".to_owned(),
                    have: "1.0".to_owned(),
                    need: "5.0".to_owned(),
                },
                "ledger.insufficient_balance",
            ),
            (
                LedgerError::DestinationInvalid {
                    destination: "GABCDE".to_owned(),
                },
                "ledger.destination_invalid",
            ),
            (
                LedgerError::TrustlineMissing {
                    asset: "USDC:GA...".to_owned(),
                    account: "GABCDE".to_owned(),
                },
                "ledger.trustline_missing",
            ),
            (
                LedgerError::TrustlineLimitInvalid,
                "ledger.trustline_limit_invalid",
            ),
            (
                LedgerError::OpFailed {
                    op: "Payment".to_owned(),
                    result_code: "op_no_trust".to_owned(),
                },
                "ledger.op_failed",
            ),
        ];

        assert_code_round_trips!(cases);

        let wallet_err = WalletError::Ledger(LedgerError::InsufficientBalance {
            asset: "XLM".to_owned(),
            have: "1.0".to_owned(),
            need: "5.0".to_owned(),
        });
        assert_eq!(wallet_err.category(), ErrorCategory::Ledger);
    }

    // ── Submission errors ────────────────────────────────────────────────────

    #[test]
    fn submission_code_round_trip() {
        // SubmissionError::TxTimeout carries both tx_hash and seconds.
        let full_hash =
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_owned();
        let cases: Vec<(SubmissionError, &'static str)> = vec![
            (
                SubmissionError::IntentRecordUnavailable {
                    class: "window_unavailable",
                },
                "submission.intent_record_unavailable",
            ),
            (
                SubmissionError::IntentBindingMismatch { field: "signers" },
                "submission.intent_binding_mismatch",
            ),
            (
                SubmissionError::OperationCapacity {
                    detail: "envelope_size",
                },
                "operation.capacity",
            ),
            (
                SubmissionError::OperationAttemptOpen,
                "operation.attempt_open",
            ),
            (
                SubmissionError::OperationAttemptLimit,
                "operation.attempt_limit",
            ),
            (
                SubmissionError::SequenceNumberStale,
                "submission.sequence_number_stale",
            ),
            (
                SubmissionError::TxMalformed {
                    detail: "invalid source account".to_owned(),
                },
                "submission.tx_malformed",
            ),
            (
                SubmissionError::TxAlreadySubmitted {
                    hash: "deadbeef".to_owned(),
                },
                "submission.tx_already_submitted",
            ),
            (
                SubmissionError::TxTimeout {
                    tx_hash: full_hash.clone(),
                    seconds: 30,
                },
                "submission.tx_timeout",
            ),
            (
                SubmissionError::FeeBumpInnerRejected {
                    inner_result_code: "TxBadAuth".to_owned(),
                    inner_tx_hash_redacted: "abcd1234...efgh5678".to_owned(),
                },
                "submission.feebump_inner_rejected",
            ),
            (
                SubmissionError::AuthMismatch {
                    reason: AuthMismatchReason::EntryMutated,
                },
                "submission.auth_mismatch",
            ),
            (
                SubmissionError::OnChainFailed {
                    code: "ledger.insufficient_balance".to_owned(),
                },
                "submission.on_chain_failed",
            ),
            (
                SubmissionError::RecordUnavailable {
                    detail: "receipt store is not writable".to_owned(),
                },
                "submission.record_unavailable",
            ),
            (
                SubmissionError::ReceiptStoreUnreadable {
                    detail: "receipt store is not readable".to_owned(),
                },
                "submission.record_unavailable",
            ),
            (
                SubmissionError::SettlementUnverifiable,
                "submission.settlement_unverifiable",
            ),
            (
                SubmissionError::HashMismatch {
                    local: full_hash.clone(),
                    server: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_owned(),
                },
                "submission.hash_mismatch",
            ),
        ];

        assert_code_round_trips!(&cases);

        let unverifiable = WalletError::Submission(SubmissionError::SettlementUnverifiable);
        assert_eq!(unverifiable.code(), "submission.settlement_unverifiable");
        assert_eq!(
            unverifiable.to_string(),
            "Authenticated settlement evidence is unavailable."
        );

        // A cached failed receipt is categorized as Submission (non-network),
        // never Network, and preserves the recorded wire code in its field.
        let on_chain = WalletError::Submission(SubmissionError::OnChainFailed {
            code: "ledger.insufficient_balance".to_owned(),
        });
        assert_eq!(on_chain.category(), ErrorCategory::Submission);
        assert_eq!(on_chain.code(), "submission.on_chain_failed");

        // TxTimeout Display redacts to first-8-last-8.
        let timeout_err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: full_hash.clone(),
            seconds: 60,
        });
        let msg = timeout_err.message();
        assert!(
            msg.contains("..."),
            "TxTimeout Display must redact the hash: {msg}"
        );
        assert!(msg.contains("abcdef01"), "must show first-8: {msg}");
        assert!(msg.contains("23456789"), "must show last-8: {msg}");
        assert!(!msg.contains(&full_hash), "must NOT show full hash: {msg}");
        assert!(
            msg.ends_with(
                "; its outcome is unknown: settle it by its transaction hash and do not resubmit"
            ),
            "TxTimeout Display must name the recovery: {msg}"
        );

        // TxAlreadySubmitted Display redacts to first-8-last-8.
        let already_err = WalletError::Submission(SubmissionError::TxAlreadySubmitted {
            hash: full_hash.clone(),
        });
        let msg = already_err.message();
        assert!(
            msg.contains("..."),
            "TxAlreadySubmitted Display must redact the hash: {msg}"
        );
        assert!(msg.contains("abcdef01"), "must show first-8: {msg}");
        assert!(msg.contains("23456789"), "must show last-8: {msg}");
        assert!(!msg.contains(&full_hash), "must NOT show full hash: {msg}");

        // HashMismatch Display redacts BOTH hashes to first-8-last-8.
        let server_hash =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned();
        let mismatch_err = WalletError::Submission(SubmissionError::HashMismatch {
            local: full_hash.clone(),
            server: server_hash.clone(),
        });
        let msg = mismatch_err.message();
        assert!(msg.contains("abcdef01"), "must show local first-8: {msg}");
        assert!(msg.contains("01234567"), "must show server first-8: {msg}");
        assert!(
            !msg.contains(&full_hash),
            "must NOT show the full local hash: {msg}"
        );
        assert!(
            !msg.contains(&server_hash),
            "must NOT show the full server hash: {msg}"
        );
    }

    // ── Internal errors ──────────────────────────────────────────────────────

    #[test]
    fn internal_code_round_trip() {
        let cases: &[(InternalError, &'static str)] = &[
            (
                InternalError::InvariantViolated {
                    detail: "option was None".to_owned(),
                },
                "internal.invariant_violated",
            ),
            (
                InternalError::UnexpectedState {
                    detail: "state machine in terminal state".to_owned(),
                },
                "internal.unexpected_state",
            ),
            (
                InternalError::SerialisationFailed {
                    source: serde_json_error_fixture(),
                },
                "internal.serialisation_failed",
            ),
        ];

        assert_code_round_trips!(cases);

        let wallet_err = WalletError::Internal(InternalError::InvariantViolated {
            detail: "test".to_owned(),
        });
        assert_eq!(wallet_err.category(), ErrorCategory::Internal);
    }

    /// Every recovery refusal and the account regression keep their own codes
    /// through the wallet error envelope, and their texts carry the detail.
    #[test]
    fn recovery_codes_round_trip() {
        let cases: Vec<(WalletError, &'static str, ErrorCategory)> = vec![
            (
                SubmissionError::RecoveryEvidencePending {
                    detail: "missing_field",
                }
                .into(),
                "recovery.evidence_pending",
                ErrorCategory::Submission,
            ),
            (
                SubmissionError::RecoveryEndpointDisagreement {
                    detail: "status_result_mismatch",
                }
                .into(),
                "recovery.endpoint_disagreement",
                ErrorCategory::Submission,
            ),
            (
                SubmissionError::RecoveryRetryRefused.into(),
                "recovery.retry_refused",
                ErrorCategory::Submission,
            ),
            (
                NetworkError::AccountLedgerRegressed {
                    latest_ledger: 99,
                    readiness_ledger: 100,
                }
                .into(),
                "account.ledger_regressed",
                ErrorCategory::Network,
            ),
        ];
        for (error, code, category) in cases {
            assert_eq!(error.code(), code, "{error:?}");
            assert_eq!(error.category(), category, "{error:?}");
        }
        let regressed = NetworkError::AccountLedgerRegressed {
            latest_ledger: 99,
            readiness_ledger: 100,
        };
        assert_ne!(regressed.code(), "network.rpc_unreachable");
        assert!(regressed.to_string().contains("ledger 99"), "{regressed}");
        assert!(regressed.to_string().contains("ledger 100"), "{regressed}");
        let pending = SubmissionError::RecoveryEvidencePending {
            detail: "invalid_time",
        };
        assert!(pending.to_string().contains("invalid_time"), "{pending}");
        let disagreement = SubmissionError::RecoveryEndpointDisagreement {
            detail: "fee_invalid",
        };
        assert!(
            disagreement.to_string().contains("fee_invalid"),
            "{disagreement}"
        );
    }

    /// Every operation store refusal keeps its code through the wallet error
    /// envelope, and the store's defect code is the internal one.
    #[test]
    fn operation_codes_round_trip() {
        assert_eq!(
            ValidationError::OperationUnknown.to_string(),
            "no retained operation has this business_id; that does not prove that nothing was sent"
        );
        let cases: Vec<(WalletError, &'static str, ErrorCategory)> = vec![
            (
                ValidationError::BusinessIdRequired.into(),
                "validation.business_id_required",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::BusinessIdInvalid.into(),
                "validation.business_id_invalid",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::OperationBusinessIdConflict.into(),
                "operation.business_id_conflict",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::OperationBusinessIdMismatch.into(),
                "operation.business_id_mismatch",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::StatusSelectors { detail: "neither" }.into(),
                "validation.usage_error",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::OperationUnknown.into(),
                "operation.unknown",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::ResetOperationsOpen { open: 1 }.into(),
                "reset.operations_open",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::TotalEpochUnavailable {
                    detail: "absent".to_owned(),
                }
                .into(),
                "policy.total_epoch_unavailable",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::TotalEpochStale.into(),
                "policy.total_epoch_stale",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::TotalEpochRetired.into(),
                "policy.total_epoch_retired",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::UnlistedApprovalRequired.into(),
                "policy.approval_required",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::AccountingOverflow.into(),
                "policy.accounting_overflow",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::AccountingInvalid.into(),
                "policy.accounting_invalid",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::ResetApprovalsPending { pending: 1 }.into(),
                "reset.approvals_pending",
                ErrorCategory::Validation,
            ),
            (
                ValidationError::AuditAppendFailed {
                    detail: "disk full".to_owned(),
                }
                .into(),
                "audit.append_failed",
                ErrorCategory::Validation,
            ),
            (
                SubmissionError::OperationCapacity {
                    detail: "file_size",
                }
                .into(),
                "operation.capacity",
                ErrorCategory::Submission,
            ),
            (
                SubmissionError::OperationAttemptOpen.into(),
                "operation.attempt_open",
                ErrorCategory::Submission,
            ),
            (
                SubmissionError::OperationAttemptLimit.into(),
                "operation.attempt_limit",
                ErrorCategory::Submission,
            ),
            (
                InternalError::UnexpectedState {
                    detail: "a 37th commit id".to_owned(),
                }
                .into(),
                "internal.unexpected_state",
                ErrorCategory::Internal,
            ),
        ];
        for (error, code, category) in cases {
            assert_eq!(error.code(), code, "{error:?}");
            assert_eq!(error.category(), category, "{error:?}");
        }
        let capacity = SubmissionError::OperationCapacity {
            detail: "envelope_size",
        };
        assert!(capacity.to_string().contains("envelope_size"), "{capacity}");
        let open = ValidationError::ResetOperationsOpen { open: 3 };
        assert!(open.to_string().contains("3 open operation"), "{open}");
    }

    // ── WalletError::SmartAccount variant ────────────────────────────────────

    /// `WalletError::SmartAccount` must emit its `wire_code` as the envelope
    /// `error.code` field.
    #[test]
    #[allow(clippy::expect_used, reason = "test-only")]
    fn wallet_error_smart_account_envelope_emits_sa_wire_code() {
        use crate::envelope::Envelope;

        let err = WalletError::SmartAccount {
            wire_code: "sa.deployment_failed",
            message: "build phase: address derivation failed".to_owned(),
        };
        let envelope = Envelope::<()>::err(&err);
        let json = serde_json::to_string(&envelope).expect("Envelope serialises to JSON");
        assert!(
            json.contains("\"code\":\"sa.deployment_failed\""),
            "envelope JSON must contain sa.deployment_failed wire code; got: {json}"
        );
        assert!(
            !json.contains("validation.address_invalid"),
            "envelope must not emit validation.address_invalid; got: {json}"
        );
        assert!(!envelope.ok);
    }

    /// `WalletError::PolicyDenied` reports the wire code of the denial it
    /// carries across sampled denial families, so a refused reservation reads
    /// as the gate's own refusal on the envelope. Its text gives the reason in
    /// words, and the wait where the reason has one.
    #[test]
    fn wallet_error_policy_denied_reports_the_code_and_the_words_of_its_reason() {
        use crate::policy::DenyReason;

        let reasons = [
            (
                DenyReason::RateLimitExceeded {
                    window: "1m".to_owned(),
                    max_calls: 5,
                    calls_in_window: 5,
                },
                "the limit of calls is reached: 5 counted in the last 1m, 5 allowed",
            ),
            (
                DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 100,
                    attempted_stroops: 40,
                    period_used_stroops: 70,
                },
                "0.000007 XLM is used and 0.000004 XLM more would pass the limit of 0.00001 XLM \
                 per 1d",
            ),
            (
                DenyReason::AccountCoveragePending {
                    retry_after_seconds: 310,
                },
                "the wallet has no usable reading of the account balance; repeat the operation \
                 after about 310 seconds",
            ),
            (DenyReason::NoMatchingRule, "no rule allows this operation"),
        ];
        for (reason, words) in reasons {
            let expected = reason.wire_code();
            let err = WalletError::PolicyDenied {
                reason: Box::new(reason),
            };
            assert_eq!(err.code(), expected, "{err}");
            assert_eq!(err.category(), ErrorCategory::Policy);
            assert_eq!(
                err.to_string(),
                format!("this operation was denied by operator policy: {words}")
            );
        }
    }

    /// `WalletError::SmartAccount` code round-trip.
    #[test]
    fn smart_account_code_round_trip() {
        let cases: &[(&'static str, &'static str)] = &[
            ("sa.ok", "sa.ok"),
            ("sa.deployment_failed", "sa.deployment_failed"),
        ];
        for (wire_code, expected_code) in cases {
            let err = WalletError::SmartAccount {
                wire_code,
                message: "test message".to_owned(),
            };
            assert_eq!(
                err.code(),
                *expected_code,
                "code() must return the wire_code for SmartAccount variant"
            );
        }
    }

    /// Checks that `WalletError::SmartAccount` `Display` output for sample
    /// diagnostic strings contains no whitespace-delimited 56-character ASCII
    /// uppercase/digit word.
    #[test]
    fn display_no_secret_markers_smart_account() {
        let payloads: &[&str] = &[
            "non-secret diagnostic: build phase",
            "rpc call failed at simulate: connection refused",
            "WASM hash mismatch: observed 06186e93, expected 5603378c",
            &"a".repeat(64), // 64-char hex run (acceptable in message; must not be amplified)
        ];
        for p in payloads {
            let err = WalletError::SmartAccount {
                wire_code: "sa.deployment_failed",
                message: (*p).to_owned(),
            };
            let display = err.to_string();
            // Check that no whitespace-delimited word is a 56-character uppercase/digit run.
            let has_sstrkey_shape = display.split_whitespace().any(|word| {
                word.len() == 56
                    && word
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            });
            assert!(
                !has_sstrkey_shape,
                "WalletError::SmartAccount Display must not produce an S-strkey-shaped run \
                 (payload={p:?}): {display}"
            );
        }
    }

    // ── Display does not contain secret markers ───────────────────────────────

    /// Asserts that rendered `Display` text for sampled `ValidationError` cases
    /// contains no compile-time secret markers or secret patterns detected by
    /// `assert_no_secret_bytes`.
    #[test]
    fn display_no_secret_markers_validation() {
        let cases = [
            WalletError::Validation(ValidationError::AmountUnitsRequired),
            WalletError::Validation(ValidationError::AmountPrecisionExceeded {
                field: "--amount".into(),
            }),
            WalletError::Validation(ValidationError::MemoRequired {
                destination: "GABCDEFGHIJKLMNOPQRSTUVWXYZ012345678901234567890123456".to_owned(),
            }),
            WalletError::Validation(ValidationError::MemoInvalidType {
                memo_type: "HASH (must be exactly 64 hex characters)".into(),
            }),
            WalletError::Validation(ValidationError::address_argument("address")),
            WalletError::Validation(ValidationError::AssetInvalid {
                field: "asset".into(),
            }),
            WalletError::Validation(ValidationError::ProfileNotFound),
            WalletError::Validation(ValidationError::InvalidPluginName {
                reason: "invalid character".to_owned(),
            }),
            WalletError::Validation(ValidationError::MemoMutuallyExclusive),
            WalletError::Validation(ValidationError::BundleTooLarge { got: 51, max: 50 }),
            WalletError::Validation(ValidationError::UnsupportedFeeMode {
                mode: "auto".to_owned(),
                reason: "pass an explicit stroops value".to_owned(),
            }),
            WalletError::Validation(ValidationError::RelayerNotImplemented),
            WalletError::Validation(ValidationError::SecretEnvNotSet),
            WalletError::Validation(ValidationError::SecretEnvInvalid),
            WalletError::Validation(ValidationError::SignerSourceRequired {
                detail: "no signer-source flag specified; pass --secret-env <VAR> \
                         or --sign-with-ledger"
                    .to_owned(),
            }),
            WalletError::Validation(ValidationError::ProtectedSecretEnvRefused),
        ];
        for err in &cases {
            let msg = err.message();
            assert_no_compile_time_secret_markers(&msg);
            assert_no_secret_bytes(msg.as_bytes());
        }
    }

    #[test]
    fn display_no_secret_markers_network() {
        for error in witness_errors() {
            let text = error.to_string();
            for forbidden in [
                "private-path",
                "token=",
                "user:",
                "credential-marker",
                "secret-marker",
            ] {
                assert!(!text.contains(forbidden), "{text}");
            }
            let omits_endpoint = matches!(
                error,
                NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::OracleNotConfigured
                        | WitnessUnavailableReason::NoThresholdForAsset { .. }
                        | WitnessUnavailableReason::EnvelopeMismatch { .. }
                } | NetworkError::WitnessDivergence { .. }
            );
            assert_eq!(
                text.contains("'https://oracle.example:8443'"),
                !omits_endpoint,
                "{text}"
            );
        }
        let cases = [
            WalletError::Network(NetworkError::RpcTimeout {
                url: "https://rpc.example.com".to_owned(),
                timeout_secs: 30,
            }),
            WalletError::Network(NetworkError::RpcUnreachable {
                url: "https://rpc.example.com".to_owned(),
                reason: "connection refused".to_owned(),
            }),
            WalletError::Network(NetworkError::FriendbotMainnetForbidden),
            WalletError::Network(NetworkError::AccountNotFound {
                account_id: "GABCDEFGHIJKLMNOPQR".to_owned(),
            }),
            WalletError::Network(NetworkError::MainnetWriteForbidden),
            WalletError::Network(NetworkError::HorizonUnavailable { status: 503 }),
            WalletError::Network(NetworkError::EndpointNetworkMismatch {
                expected: crate::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
                server: ReportedPassphrase::from_reported("Some Private Network ; 2026"),
            }),
            WalletError::Network(NetworkError::EndpointIdentityUnavailable {
                url: "https://rpc.example.com".to_owned(),
            }),
            WalletError::Network(NetworkError::EndpointNotReady {
                reason: "ledger 100 closed 61 s ago; the endpoint or the host clock is behind"
                    .to_owned(),
            }),
            WalletError::Network(NetworkError::PreSendTimeout {
                read: "signer-set read".to_owned(),
                budget_secs: 30,
            }),
            WalletError::Network(NetworkError::UnsupportedProtocolVersion {
                protocol_version: 31,
                supported_min: 28,
                supported_max: 30,
            }),
            WalletError::Network(NetworkError::EnvelopeSignedForMainnet),
            WalletError::Network(NetworkError::EnvelopeSignatureUnverifiable),
            WalletError::Network(NetworkError::EnvelopeUnsigned {
                missing: MissingSignatures::Transaction,
            }),
            WalletError::Network(NetworkError::FriendbotAccountAlreadyFunded {
                account_id: "GABCDEFGHIJKLMNOPQR".to_owned(),
            }),
        ];
        for err in &cases {
            let msg = err.message();
            assert_no_compile_time_secret_markers(&msg);
            assert_no_secret_bytes(msg.as_bytes());
        }
    }

    /// The already-funded refusal names the account Friendbot refused.
    #[test]
    fn friendbot_account_already_funded_names_the_account() {
        let err = WalletError::Network(NetworkError::FriendbotAccountAlreadyFunded {
            account_id: "GABCDEFGHIJKLMNOPQR".to_owned(),
        });
        assert_eq!(err.code(), "network.friendbot_account_already_funded");
        assert_eq!(
            err.message(),
            "account 'GABCDEFGHIJKLMNOPQR' is already funded or was created by an earlier Friendbot attempt; check its balance before continuing"
        );
    }

    /// The pre-send budget refusal names the read and the budget, says that
    /// nothing was sent, and carries the `network.pre_send_timeout` code.
    #[test]
    fn pre_send_timeout_names_the_read_and_the_budget() {
        let err = WalletError::Network(NetworkError::PreSendTimeout {
            read: "endpoint identity probe".to_owned(),
            budget_secs: 30,
        });
        assert_eq!(err.code(), "network.pre_send_timeout");
        assert_eq!(
            err.message(),
            "the endpoint identity probe did not answer within the pre-send budget of 30 s; \
             nothing was sent"
        );
    }

    /// The not-ready refusal carries its reason after a fixed prefix and the
    /// `network.endpoint_not_ready` code.
    #[test]
    fn endpoint_not_ready_names_the_reason() {
        let err = WalletError::Network(NetworkError::EndpointNotReady {
            reason: "ledger 100 closed 61 s ago; the endpoint or the host clock is behind"
                .to_owned(),
        });
        assert_eq!(err.code(), "network.endpoint_not_ready");
        assert_eq!(
            err.message(),
            "the endpoint is not ready for a transaction: ledger 100 closed 61 s ago; the \
             endpoint or the host clock is behind"
        );
    }

    /// The unsupported-protocol refusal names the advertised version and both
    /// ends of the supported range, so an operator can read all three from the
    /// message alone. The three values are distinct, so each assertion finds
    /// one field.
    #[test]
    fn unsupported_protocol_version_names_the_version_and_the_range() {
        let err = WalletError::Network(NetworkError::UnsupportedProtocolVersion {
            protocol_version: 31,
            supported_min: 28,
            supported_max: 30,
        });
        assert_eq!(err.code(), "network.unsupported_protocol_version");
        let msg = err.message();
        for (field, value) in [
            ("protocol_version", "31"),
            ("supported_min", "28"),
            ("supported_max", "30"),
        ] {
            assert!(
                msg.contains(value),
                "the message must name {field} ({value}): {msg}"
            );
        }
    }

    /// A non-public network passphrase never reaches the `Display` surface of
    /// [`NetworkError::EndpointNetworkMismatch`]; the two canonical public
    /// constants do.
    ///
    /// The discriminating assertion is the absence of the private passphrase
    /// substring: rendering it verbatim would disclose the identity of an
    /// operator's own network through an error that is logged and forwarded.
    #[test]
    fn endpoint_network_mismatch_redacts_non_public_passphrases() {
        const PRIVATE: &str = "Operator Private Chain ; March 2026";

        let err = WalletError::Network(NetworkError::EndpointNetworkMismatch {
            expected: crate::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
            server: ReportedPassphrase::from_reported(PRIVATE),
        });
        let msg = err.message();
        assert!(
            !msg.contains(PRIVATE),
            "a non-public passphrase must not render verbatim: {msg}"
        );
        assert!(
            msg.contains("<other network>"),
            "a non-public passphrase must render as the placeholder: {msg}"
        );
        assert!(
            msg.contains(crate::profile::caip2::TESTNET_PASSPHRASE),
            "the canonical testnet passphrase must render verbatim: {msg}"
        );

        // Mainnet on the server side renders verbatim as well: an operator
        // reading this message needs to see which public network answered.
        let err = WalletError::Network(NetworkError::EndpointNetworkMismatch {
            expected: PRIVATE.to_owned(),
            server: ReportedPassphrase::from_reported(crate::profile::caip2::MAINNET_PASSPHRASE),
        });
        let msg = err.message();
        assert!(
            msg.contains(crate::profile::caip2::MAINNET_PASSPHRASE),
            "the canonical mainnet passphrase must render verbatim: {msg}"
        );
        assert!(
            !msg.contains(PRIVATE),
            "a non-public declared passphrase must not render verbatim: {msg}"
        );
    }

    /// The `Debug` output of the variant, and of a `WalletError` that holds
    /// it, renders the class of the endpoint's passphrase and never the value.
    #[test]
    fn endpoint_network_mismatch_debug_renders_the_class() {
        const PRIVATE: &str = "Operator Private Chain ; March 2026";

        let variant = NetworkError::EndpointNetworkMismatch {
            expected: crate::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
            server: ReportedPassphrase::from_reported(PRIVATE),
        };
        let variant_debug = format!("{variant:?}");
        let wallet_debug = format!("{:?}", WalletError::Network(variant));
        for debug in [variant_debug, wallet_debug] {
            assert!(!debug.contains(PRIVATE), "{debug}");
            assert!(!debug.contains("Operator"), "{debug}");
            assert!(
                debug.contains(r#"server: ReportedPassphrase("<other network>")"#),
                "{debug}"
            );
        }

        for public in [
            crate::profile::caip2::TESTNET_PASSPHRASE,
            crate::profile::caip2::MAINNET_PASSPHRASE,
        ] {
            let reported = ReportedPassphrase::from_reported(public);
            assert_eq!(reported.as_str(), public);
            assert_eq!(reported.to_string(), public);
        }
        assert_eq!(
            ReportedPassphrase::from_reported("").as_str(),
            "<other network>"
        );
    }

    #[test]
    fn display_no_secret_markers_remaining() {
        let full_hash =
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_owned();
        let cases = [
            WalletError::Auth(AuthError::KeyringLocked),
            WalletError::Auth(AuthError::KeyringPlatformError {
                detail: "write unknown credential store: credential store operation failed"
                    .to_owned(),
            }),
            WalletError::Auth(AuthError::KeyringInteractiveSessionRequired),
            WalletError::Auth(AuthError::KeyringNotFound {
                cause: crate::error::KeyringMissingCause::MissingEntry,
            }),
            WalletError::Auth(AuthError::KeyringConfigInvalid {
                detail: "STELLAR_AGENT_HEADLESS_KEYRING_KEY: value has base64 padding".to_owned(),
            }),
            WalletError::Auth(AuthError::HardwareUserRefused),
            WalletError::Auth(AuthError::SignerKindMismatch {
                signer_kind: "software",
                requested_primitive: "sign_webauthn_assertion",
            }),
            WalletError::WalletState(WalletStateError::HardwareNotFound),
            WalletError::WalletState(WalletStateError::HardwareTimeout),
            WalletError::WalletState(WalletStateError::HardwareWrongApp {
                expected: "Stellar".to_owned(),
                got: "Ethereum".to_owned(),
            }),
            WalletError::WalletState(WalletStateError::KeyringCorrupted {
                detail: "bad checksum".to_owned(),
            }),
            WalletError::WalletState(WalletStateError::UnlockFailed {
                detail: "invalid TTL 601s: TTL exceeds the maximum".to_owned(),
            }),
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "bad bytes".to_owned(),
            }),
            WalletError::Ledger(LedgerError::InsufficientBalance {
                asset: "XLM".to_owned(),
                have: "1.0".to_owned(),
                need: "5.0".to_owned(),
            }),
            WalletError::Ledger(LedgerError::DestinationInvalid {
                destination: "GABCDE".to_owned(),
            }),
            WalletError::Ledger(LedgerError::TrustlineMissing {
                asset: "USDC".to_owned(),
                account: "GABCDE".to_owned(),
            }),
            WalletError::Ledger(LedgerError::OpFailed {
                op: "Payment".to_owned(),
                result_code: "op_no_trust".to_owned(),
            }),
            WalletError::Submission(SubmissionError::SequenceNumberStale),
            WalletError::Submission(SubmissionError::TxMalformed {
                detail: "bad".to_owned(),
            }),
            WalletError::Submission(SubmissionError::TxAlreadySubmitted {
                hash: full_hash.clone(),
            }),
            WalletError::Submission(SubmissionError::TxTimeout {
                tx_hash: "aabb1122ccddeeff".to_owned(),
                seconds: 30,
            }),
            WalletError::Submission(SubmissionError::FeeBumpInnerRejected {
                inner_result_code: "TxBadAuth".to_owned(),
                inner_tx_hash_redacted: "abcd1234...efgh5678".to_owned(),
            }),
            WalletError::Submission(SubmissionError::AuthMismatch {
                reason: AuthMismatchReason::EntryMutated,
            }),
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: "receipt store is not writable".to_owned(),
            }),
            WalletError::Submission(SubmissionError::HashMismatch {
                local: full_hash.clone(),
                server: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            }),
            WalletError::Internal(InternalError::InvariantViolated {
                detail: "test".to_owned(),
            }),
            WalletError::Internal(InternalError::UnexpectedState {
                detail: "test".to_owned(),
            }),
            WalletError::Internal(InternalError::SerialisationFailed {
                source: serde_json_error_fixture(),
            }),
            WalletError::Io {
                source_kind: IoSource::AuditWriterSetup,
                message: "permission denied".into(),
            },
        ];
        for err in &cases {
            let msg = err.message();
            assert_no_compile_time_secret_markers(&msg);
            assert_no_secret_bytes(msg.as_bytes());
        }
    }

    #[test]
    #[allow(clippy::expect_used, reason = "test assertion")]
    fn approval_failure_wire_codes_and_messages() {
        assert_eq!(
            ApprovalFailure::entry_gone().to_string(),
            "the approval of this action is gone; check the status of the action first. If it was never sent and the owner still wants it, prepare it again with another business_id"
        );
        let revoked = WalletError::Approval(ApprovalFailure::revoked());
        let envelope = serde_json::to_value(crate::envelope::Envelope::<()>::err(&revoked))
            .expect("error envelope");
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"]["code"], "approval.revoked");
        assert_eq!(
            envelope["error"]["message"],
            "this approval has been revoked; the action may already be sent, so check its status first. If it was never sent and the owner still wants it, prepare it again with another business_id"
        );
        let tls = WalletError::Approval(ApprovalFailure::RemoteTlsUnavailable {
            detail: "cert_path is absent".to_owned(),
        });
        assert_eq!(tls.code(), "approve.remote_tls_unavailable");
        assert_eq!(tls.category(), ErrorCategory::Approval);
        assert_eq!(
            tls.to_string(),
            "Remote approval TLS configuration is unavailable: cert_path is absent"
        );
        assert_eq!(tls.message(), tls.to_string());
        let cases = [
            (
                ApprovalFailure::NotFound {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.not_found",
            ),
            (
                ApprovalFailure::Revoked {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.revoked",
            ),
            (
                ApprovalFailure::Expired {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.expired",
            ),
            (
                ApprovalFailure::AlreadyAttested {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.already_attested",
            ),
            (
                ApprovalFailure::UserMismatch {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.user_mismatch",
            ),
            (
                ApprovalFailure::ClockError {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.clock_error",
            ),
            (
                ApprovalFailure::Sha256HexError {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.sha256_hex_error",
            ),
            (
                ApprovalFailure::KeyDecodeFailed {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.key_decode_failed",
            ),
            (
                ApprovalFailure::KeyLengthError {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.key_length_error",
            ),
            (
                ApprovalFailure::BindingMismatch {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.binding_mismatch",
            ),
            (
                ApprovalFailure::GrantPersist {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.grant_persist",
            ),
            (
                ApprovalFailure::WrongKind {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.wrong_kind",
            ),
            (
                ApprovalFailure::Rejected {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.rejected",
            ),
            (
                ApprovalFailure::Consumed {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.consumed",
            ),
            (
                ApprovalFailure::RecordFailed {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.record_failed",
            ),
            (
                ApprovalFailure::UidUnavailable {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.uid_unavailable",
            ),
            (
                ApprovalFailure::Denied {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.denied",
            ),
            (
                ApprovalFailure::StoreDirError {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.store_dir_error",
            ),
            (
                ApprovalFailure::PermissionDenied {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.permission_denied",
            ),
            (
                ApprovalFailure::InvalidNonceLength {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.invalid_nonce_length",
            ),
            (
                ApprovalFailure::WriterLocked {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.writer_locked",
            ),
            (
                ApprovalFailure::StoreOpenFailed {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.store_open_failed",
            ),
            (
                ApprovalFailure::GcFailed {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.gc_failed",
            ),
            (
                ApprovalFailure::AttestationInvalid {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.attestation_invalid",
            ),
            (
                ApprovalFailure::EntryInconsistent {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.entry_inconsistent",
            ),
            (
                ApprovalFailure::OperatorCredentialRevoked {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.operator_credential_revoked",
            ),
            (
                ApprovalFailure::RemoteAuthorizationUnavailable {
                    detail: "operator diagnostic".to_owned(),
                },
                "approval.remote_authorization_unavailable",
            ),
        ];
        for (failure, code) in cases {
            let error = WalletError::Approval(failure);
            assert_eq!(error.code(), code);
            assert_eq!(error.category(), ErrorCategory::Approval);
            assert_eq!(error.to_string(), "operator diagnostic");
            assert_eq!(error.message(), "operator diagnostic");
        }
    }

    #[test]
    fn spent_record_failure_wire_code_and_message() {
        let error = WalletError::Approval(ApprovalFailure::SpentRecordUnavailable {
            reason: "it cannot be read",
        });
        assert_eq!(error.code(), "approval.spent_record_unavailable");
        assert_eq!(error.category(), ErrorCategory::Approval);
        assert_eq!(
            error.to_string(),
            "the record of spent rule approvals is unavailable (it cannot be read); the rule was not installed"
        );
    }

    #[test]
    fn presence_failure_wire_codes_and_messages() {
        let cases = [
            (
                ApprovalFailure::PresenceRequired,
                "approval.presence_required",
                "Protected consent requires a verified assertion from an approval credential in the owner-signed policy; use the local passkey approval page.",
            ),
            (
                ApprovalFailure::PresenceInvalid,
                "approval.presence_invalid",
                "The presence assertion is invalid; start a new approval ceremony.",
            ),
            (
                ApprovalFailure::PresenceChanged,
                "approval.presence_changed",
                "The consent details have changed; reload the approval page and review them again.",
            ),
            (
                ApprovalFailure::PresenceExpired,
                "approval.presence_expired",
                "The presence challenge has expired; start a new approval ceremony.",
            ),
            (
                ApprovalFailure::PresenceConsumed,
                "approval.presence_consumed",
                "The presence challenge is unavailable or already used; start a new approval ceremony.",
            ),
            (
                ApprovalFailure::PresencePolicyUnavailable,
                "approval.presence_policy_unavailable",
                "The current owner-signed protected policy cannot be verified; restore a valid policy and start a new approval ceremony.",
            ),
            (
                ApprovalFailure::PresencePolicyBusy,
                "approval.presence_policy_busy",
                "The owner-signed policy, the passkey records or the approval store are in use by another request; try again.",
            ),
            (
                ApprovalFailure::ListenerPolicyStale,
                "approval.listener_policy_stale",
                "The approval listener serves an earlier owner-signed protected policy; restart it under the current policy.",
            ),
            (
                ApprovalFailure::CertPinMismatch,
                "approval.cert_pin_mismatch",
                "The served certificate does not match the owner-signed pin; install the pinned certificate or sign a new pin.",
            ),
            (
                ApprovalFailure::OriginProfileMismatch,
                "approval.origin_profile_mismatch",
                "The profile's remote approval rp_id is not the host of the owner-signed approval origin.",
            ),
            (
                ApprovalFailure::OriginSignedRemote,
                "approval.origin_signed_remote",
                "The owner-signed policy serves protected consent at its approval origin; approve there.",
            ),
            (
                ApprovalFailure::ListenerBusy,
                "approval.listener_busy",
                "Another approval listener holds the remote approval socket; approve in the running inbox.",
            ),
            (
                ApprovalFailure::PresenceBrowserRequired,
                "approval.presence_browser_required",
                "Protected consent requires a local browser with WebAuthn user verification; no approval is recorded.",
            ),
            (
                ApprovalFailure::PresenceUnavailable,
                "approval.presence_unavailable",
                "The presence ceremony cannot start or complete; no approval is recorded.",
            ),
            (
                ApprovalFailure::PresenceCanceled,
                "approval.presence_canceled",
                "The approval on this page is canceled. An approval that you gave on another page still counts.",
            ),
            (
                ApprovalFailure::PresenceRemoteUnsupported,
                "approval.presence_remote_unsupported",
                "Protected consent uses the local passkey page; remote approval requires a signed approval origin.",
            ),
            (
                ApprovalFailure::ConsentUndelivered {
                    generation: 3,
                    sequence: 7,
                },
                "approval.consent_undelivered",
                "delivery of this approval's consent row (generation 3, row 7) cannot be confirmed",
            ),
            (
                ApprovalFailure::EvidenceCapacity,
                "approval.evidence_capacity",
                "Consent evidence capacity is full; retry after an existing approval ends.",
            ),
        ];
        for (failure, code, message) in cases {
            let error = WalletError::Approval(failure);
            assert_eq!(error.code(), code);
            assert_eq!(error.category(), ErrorCategory::Approval);
            assert_eq!(error.to_string(), message);
            assert_eq!(error.message(), message);
        }
    }

    // ── category() consistency ────────────────────────────────────────────────

    /// Every WalletError variant must return the category matching its wrapper.
    #[test]
    fn category_consistency() {
        let pairs: &[(WalletError, ErrorCategory)] = &[
            (
                WalletError::Approval(ApprovalFailure::Denied {
                    detail: "declined".to_owned(),
                }),
                ErrorCategory::Approval,
            ),
            (
                WalletError::Validation(ValidationError::AmountUnitsRequired),
                ErrorCategory::Validation,
            ),
            (
                WalletError::Network(NetworkError::FriendbotMainnetForbidden),
                ErrorCategory::Network,
            ),
            (
                WalletError::Auth(AuthError::KeyringLocked),
                ErrorCategory::Auth,
            ),
            (
                WalletError::WalletState(WalletStateError::HardwareNotFound),
                ErrorCategory::WalletState,
            ),
            (
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: "bad bytes".to_owned(),
                }),
                ErrorCategory::Protocol,
            ),
            (
                WalletError::Ledger(LedgerError::InsufficientBalance {
                    asset: "XLM".to_owned(),
                    have: "1".to_owned(),
                    need: "2".to_owned(),
                }),
                ErrorCategory::Ledger,
            ),
            (
                WalletError::Submission(SubmissionError::SequenceNumberStale),
                ErrorCategory::Submission,
            ),
            (
                WalletError::Internal(InternalError::InvariantViolated {
                    detail: "x".to_owned(),
                }),
                ErrorCategory::Internal,
            ),
            (
                WalletError::Io {
                    source_kind: IoSource::MulticallRegistryLoad,
                    message: "permission denied".into(),
                },
                ErrorCategory::Io,
            ),
            (
                WalletError::SmartAccount {
                    wire_code: "sa.deployment_failed",
                    message: "test".to_owned(),
                },
                ErrorCategory::SmartAccount,
            ),
            (
                WalletError::PolicyDenied {
                    reason: Box::new(crate::policy::DenyReason::NoMatchingRule),
                },
                ErrorCategory::Policy,
            ),
        ];
        for (err, expected_cat) in pairs {
            assert_eq!(err.category(), *expected_cat);
        }
    }

    #[test]
    fn io_code_round_trip_known_labels() {
        let cases = [
            IoSource::MulticallRegistryLoad,
            IoSource::MulticallRegistrySave,
            IoSource::AuditWriterSetup,
            IoSource::HaltMarker,
            IoSource::ProfileSave,
        ];

        for source in cases {
            // COMPILE-CHECK: this match intentionally enumerates the closed
            // set so a new IoSource variant forces this test to be updated.
            match source {
                IoSource::MulticallRegistryLoad
                | IoSource::MulticallRegistrySave
                | IoSource::AuditWriterSetup
                | IoSource::HaltMarker
                | IoSource::ProfileSave => (),
            }
            let err = WalletError::Io {
                source_kind: source,
                message: "permission denied".into(),
            };
            assert_eq!(err.code(), source.wire_code());
            assert_eq!(err.category(), ErrorCategory::Io);
            assert!(err.message().contains(source.label()));
        }
    }

    // ── message() delegates to Display ───────────────────────────────────────

    #[test]
    fn message_delegates_to_display() {
        let err = WalletError::Validation(ValidationError::MemoRequired {
            destination: "GABC".to_owned(),
        });
        assert_eq!(err.message(), err.to_string());
    }

    // ── Sign-only mainnet refusal detail ─────────────────────────────────────

    #[test]
    fn mainnet_signing_refusal_detail_carries_the_write_refusal_code() {
        assert!(
            MAINNET_SIGNING_REFUSAL_DETAIL.contains(NetworkError::MainnetWriteForbidden.code()),
            "the detail must embed the canonical code: {MAINNET_SIGNING_REFUSAL_DETAIL}"
        );
    }

    /// The two mainnet refusals keep distinct codes: a build without mainnet
    /// writes refuses before any authorization exists, a refused
    /// authorization reports its own code, and the latter's text names no
    /// precondition, proof fact, or endpoint detail. Every refusal that
    /// denies transmission must keep only its diagnostic after a signed request.
    #[test]
    fn protected_authorization_refusal_is_distinct_and_generic() {
        let refused = WalletError::Network(NetworkError::ProtectedAuthorizationRefused);
        let forbidden = WalletError::Network(NetworkError::MainnetWriteForbidden);
        assert_eq!(refused.code(), "network.protected_authorization_refused");
        assert_eq!(forbidden.code(), "network.mainnet_write_forbidden");
        assert_eq!(refused.category(), ErrorCategory::Network);
        let text = refused.to_string();
        let denies = |text: &str| {
            // An unknown operation leaves transmission open.
            let lower = text
                .to_ascii_lowercase()
                .replace("does not prove that nothing was sent", "");
            [
                "did not sign",
                "did not send",
                "nothing was sent",
                "nothing was signed",
                "not sent",
                "not submitted",
                "not signed",
                "nothing was submitted",
                "no transaction",
                "withheld",
                "no signed challenge",
                "before submission;",
            ]
            .iter()
            .any(|phrase| lower.contains(phrase))
        };
        let mut cases = vec![
            (refused, "the protected write was refused"),
            (
                WalletError::Network(NetworkError::PreSendTimeout {
                    read: "probe".into(),
                    budget_secs: 30,
                }),
                "the probe did not answer within the pre-send budget of 30 s",
            ),
            (
                WalletError::Submission(SubmissionError::RecordUnavailable {
                    detail: "disk".into(),
                }),
                "the submission could not be durably recorded: disk",
            ),
            (
                WalletError::Submission(SubmissionError::ReceiptStoreUnreadable {
                    detail: "disk".into(),
                }),
                "the submission receipt store could not be read: disk",
            ),
            (
                WalletError::Network(NetworkError::IntentDivergence),
                "the transaction or the ledger state it reads differs from the intent its operation stored",
            ),
        ];
        for error in witness_errors() {
            let diagnostic = match error {
                NetworkError::WitnessDivergence { .. } => {
                    "cross-check refused: the primary RPC and the oracle disagree on the source account sequence (sequence delta 5)"
                }
                NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::EnvelopeMismatch { .. },
                } => {
                    "cross-check refused: the transaction's sequence does not match the observations the witness compares"
                }
                _ => continue,
            };
            cases.push((WalletError::Network(error), diagnostic));
        }
        let stale = WalletError::Submission(SubmissionError::SequenceNumberStale);
        assert_eq!(
            stale.after_signed_request(None).message(),
            format!(
                "the transaction sequence number is stale. {}",
                signed_retry(None)
            )
        );
        // A new denial in an error attribute needs a case on both sides of transmission.
        let declarations = include_str!("error.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default();
        let denials: Vec<_> = declarations
            .split("#[error(")
            .skip(1)
            .filter_map(|attr| attr.split_once(")]"))
            .filter(|(message, _)| denies(message))
            .filter_map(|(_, rest)| rest.trim_start().lines().next())
            .collect();
        assert_eq!(denials.len(), cases.len(), "{denials:?}");
        for (error, diagnostic) in cases {
            assert!(denies(&error.to_string()), "{error}");
            let (code, category) = (error.code(), error.category());
            let exposed = error.after_signed_request(None).after_signed_request(None);
            assert_eq!(exposed.code(), code);
            assert_eq!(exposed.category(), category);
            assert_eq!(
                exposed.message(),
                format!("{diagnostic}. {}", signed_retry(None)),
                "{code}"
            );
        }
        assert_eq!(
            text,
            "the protected write was refused before submission; nothing was sent"
        );
        for forbidden_word in [
            "precondition",
            "endpoint",
            "policy",
            "approval",
            "audit",
            "digest",
            "http",
            "rpc",
            "ledger",
            "nonce",
        ] {
            assert!(
                !text.to_ascii_lowercase().contains(forbidden_word),
                "{forbidden_word}: {text}"
            );
        }
    }

    /// The window-state refusals name their codes, the defect or the open
    /// count, the available remedy, serialize to an error envelope, and do not
    /// claim mainnet in their display wording.
    #[test]
    fn mainnet_window_state_refusals_carry_codes_and_remedy() {
        let unverifiable = WalletError::Validation(ValidationError::WindowStateUnverifiable {
            profile: "main".to_owned(),
            defect: "hmac_invalid",
        });
        assert_eq!(unverifiable.code(), "policy.window_state_unverifiable");
        assert_eq!(unverifiable.category(), ErrorCategory::Validation);
        let text = unverifiable.to_string();
        assert!(text.contains("main"), "{text}");
        assert!(text.contains("hmac_invalid"), "{text}");
        assert!(
            text.contains("No verb recovers such state; create a profile under a new name."),
            "{text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("mainnet"),
            "display must be chain-neutral: {text}"
        );
        let unverifiable_env = crate::envelope::Envelope::err(&unverifiable);
        assert_eq!(
            unverifiable_env
                .error
                .as_ref()
                .map(|e| (e.code.as_str(), e.message.as_str())),
            Some(("policy.window_state_unverifiable", text.as_str()))
        );
        let unverifiable_json = serde_json::to_value(&unverifiable_env).ok();
        assert_eq!(
            unverifiable_json.as_ref().map(|v| (
                &v["ok"],
                &v["error"]["code"],
                &v["error"]["message"]
            )),
            Some((
                &serde_json::json!(false),
                &serde_json::json!("policy.window_state_unverifiable"),
                &serde_json::json!(text),
            ))
        );

        let open = WalletError::Validation(ValidationError::ResetWindowStateOpenAuthorizations {
            profile: "main".to_owned(),
            open: 2,
        });
        assert_eq!(
            open.code(),
            "profile.reset_window_state_open_authorizations"
        );
        assert_eq!(open.category(), ErrorCategory::Validation);
        let open_text = open.to_string();
        assert!(open_text.contains("main"), "{open_text}");
        assert!(open_text.contains("2 open authorization"), "{open_text}");
        assert!(
            !open_text.to_ascii_lowercase().contains("mainnet"),
            "display must be chain-neutral: {open_text}"
        );
        let open_env = crate::envelope::Envelope::err(&open);
        assert_eq!(
            open_env
                .error
                .as_ref()
                .map(|e| (e.code.as_str(), e.message.as_str())),
            Some((
                "profile.reset_window_state_open_authorizations",
                open_text.as_str()
            ))
        );
        let open_json = serde_json::to_value(&open_env).ok();
        assert_eq!(
            open_json
                .as_ref()
                .map(|v| (&v["ok"], &v["error"]["code"], &v["error"]["message"])),
            Some((
                &serde_json::json!(false),
                &serde_json::json!("profile.reset_window_state_open_authorizations"),
                &serde_json::json!(open_text),
            ))
        );
    }

    use stellar_agent_test_support::rejected_value::{
        CREDENTIAL_MARKER, assert_no_marker, seed_marker,
    };

    #[test]
    fn address_and_asset_errors_name_the_field() {
        let address = ValidationError::address_argument("--destination");
        assert_eq!(
            address.to_string(),
            "--destination is not a valid Stellar account address (expected a G... or M... strkey)"
        );
        assert_eq!(address.code(), "validation.address_invalid");
        let check =
            ValidationError::address_check("--operation-id must be a 64-char lowercase hex string");
        assert_eq!(
            check.to_string(),
            "--operation-id must be a 64-char lowercase hex string"
        );
        assert_eq!(check.code(), "validation.address_invalid");
        let asset = ValidationError::AssetInvalid {
            field: "asset".into(),
        };
        assert_eq!(asset.to_string(), "asset is not a valid asset descriptor");
        assert_eq!(asset.code(), "validation.asset_invalid");
        for err in [&address, &check, &asset] {
            assert_no_marker(err, &seed_marker());
            assert_no_marker(err, CREDENTIAL_MARKER);
        }
    }

    #[test]
    fn amount_and_flag_errors_name_the_field() {
        let cases = [
            (
                ValidationError::AmountMalformed {
                    field: "--amount".into(),
                },
                "--amount could not be parsed as a valid amount",
            ),
            (
                ValidationError::AmountUnitMismatch {
                    field: "--amount".into(),
                    expected: "TST".to_owned(),
                },
                "--amount has the wrong unit; expected unit 'TST'",
            ),
            (
                ValidationError::AmountPrecisionExceeded {
                    field: "--amount".into(),
                },
                "--amount exceeds the maximum precision of 7 decimal places",
            ),
            (
                ValidationError::AmountOutOfRange {
                    field: "--amount".into(),
                },
                "--amount is outside the representable i64 stroop range",
            ),
            (
                ValidationError::OutputFormatInvalid,
                "the output format is not recognised; accepted values are 'json' and 'table'",
            ),
            (
                ValidationError::ValidUntilInvalid,
                "--valid-until is not 'none' or a valid u32 ledger sequence",
            ),
        ];
        for (err, expected) in &cases {
            assert_eq!(err.to_string(), *expected);
            assert_no_marker(err, &seed_marker());
        }
    }

    #[test]
    fn an_unreadable_halt_marker_names_one_remedy() {
        let err = ValidationError::ProfileHaltUnreadable {
            profile: "alice".to_owned(),
            detail: "denied".to_owned(),
        };
        assert!(
            err.to_string()
                .ends_with("stay refused until the owner repairs or removes the marker file"),
            "{err}"
        );
    }

    #[test]
    fn profile_not_found_names_no_profile() {
        let err = crate::profile::loader::ProfileLoadError::NotFound.to_validation_error();
        assert_eq!(
            err.to_string(),
            "the requested profile was not found in the wallet configuration; `stellar-agent profile list` shows the profiles"
        );
        assert_eq!(err.code(), "validation.profile_not_found");
        assert_no_marker(&err, &seed_marker());
    }

    /// Every message that prints a command writes the profile name as one shell
    /// argument.
    #[test]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn printed_commands_quote_the_profile_name() {
        use crate::profile::{ProfileNameSource, loader::ProfileLoadError};
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let profile = || NAME_TO_QUOTE.to_owned();
        let unsigned = crate::policy::v1::loader::load_signed_policy_text(
            "version = 1\nscope = \"profile:default\"\nrules = []\n",
            NAME_TO_QUOTE,
            &[0; 32],
            "",
        )
        .unwrap_err();
        let mut messages = vec![
            unsigned.to_string(),
            ProfileLoadError::ProtectedRequiresExplicitProfile {
                name: profile(),
                named_by: ProfileNameSource::Env,
            }
            .to_string(),
        ];
        messages.extend(
            [
                ValidationError::ProfileHalted {
                    profile: profile(),
                    halted_at: "now".to_owned(),
                    reason: None,
                },
                ValidationError::ProfileHaltUnreadable {
                    profile: profile(),
                    detail: "denied".to_owned(),
                },
                ValidationError::ProtectedRequiresExplicitProfile {
                    name: profile(),
                    named_by: ProfileNameSource::Env,
                },
                ValidationError::AuditChainKeyUnavailable { profile: profile() },
                ValidationError::AuditTipAnchorMismatch {
                    profile: profile(),
                    reason: "sequence".to_owned(),
                },
                ValidationError::AuditTipAnchorMissing {
                    profile: profile(),
                    evidence: "an anchor".to_owned(),
                },
                ValidationError::AuditReanchorNotAcknowledged {
                    profile: profile(),
                    current: "1:10".to_owned(),
                    proposed: "2:20".to_owned(),
                    unfinished_row: Some(20),
                },
                ValidationError::AuditUnauthenticatedTailNotAcknowledged {
                    profile: profile(),
                    count: 1,
                },
                ValidationError::AuditLogBindingChanged { profile: profile() },
                ValidationError::AuditBindingChangeNotAcknowledged {
                    profile: profile(),
                    missing: "--acknowledge-binding-change",
                },
            ]
            .map(|error| error.to_string()),
        );
        messages.extend(["malformed", "absent"].map(|reason| {
            AuthError::EnrolledSignerUnpinned {
                profile: profile(),
                reason,
            }
            .to_string()
        }));
        messages.extend(["missing", "unbound"].map(|reason| {
            AuthError::EnrolledIdentityUnusable {
                profile: profile(),
                reason,
                enrolled: None,
                source_flag: None,
            }
            .to_string()
        }));
        for message in &messages {
            assert_commands_quote_the_name(message);
        }
    }
}
