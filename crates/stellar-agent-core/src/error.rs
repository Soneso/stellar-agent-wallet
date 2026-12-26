//! Unified [`WalletError`] taxonomy for the Stellar agent wallet.
//!
//! Every CLI command, MCP tool, and library API surfaces errors through this
//! module, including smart-account failures ([`WalletError::SmartAccount`])
//! and policy denials ([`WalletError::PolicyDenied`]). The policy engine
//! defines its own internal [`crate::policy::PolicyError`] type, while
//! wire-level policy denials enter this taxonomy as
//! [`WalletError::PolicyDenied`].
//!
//! # Taxonomy overview
//!
//! [`WalletError`] defines the top-level error variants and maps each one to
//! an [`ErrorCategory`] slug via [`WalletError::category`]. See
//! [`WalletError`] and [`ErrorCategory`] for the full set of variants and
//! category slugs.
//!
//! [`crate::error::DefiAdapterError`] is a separate type, outside this taxonomy.
//! The DeFi adapters return it, and the CLI and the MCP server map it to a wire
//! code.
//!
//! # Wire format
//!
//! Machine-readable output uses [`WalletError::code`] to emit a stable
//! `<category>.<subcode>` string (e.g. `"validation.memo_required"`,
//! `"network.rpc_timeout"`).  The human-readable counterpart is
//! [`WalletError::message`], which delegates to [`std::fmt::Display`].
//!
//! # Classification guide
//!
//! Use [`WalletError::code`] for wire-format routing and remediation,
//! [`WalletError::category`] for coarse programmatic grouping, and
//! [`WalletError::message`] only for operator-facing text.  Callers should
//! make one classification decision per error value and carry that decision
//! through the response or log record instead of reparsing the rendered
//! message.
//!
//! # Wire-format stability policy
//!
//! Every `<category>.<subcode>` code string is part of the stable public API.
//! Agents and human operators parse these strings to route, display, and
//! remediate errors.
//!
//! - **Adding a new code** is always non-breaking.  Every outer and inner
//!   enum carries `#[non_exhaustive]`, so downstream match arms include a
//!   wildcard fallback.
//! - **Deprecating a code** requires a CHANGELOG entry under
//!   `### Deprecated` naming the code, the replacement (if any), and the
//!   target removal version.  Grace window: at least one minor version.
//! - **Renaming or removing a code silently is a breaking change** and is
//!   forbidden pre-1.0 without a `Changed` or `Removed` CHANGELOG entry
//!   carrying a migration note.
//!
//! # Account-ID redaction policy
//!
//! When an error variant carries a public account ID (`G…`/`C…`), the
//! rendered `Display` message shows the **full** account ID.  Account IDs are
//! not secret material; they are user-visible identifiers that a human
//! operator needs to audit an error.  The first-5-last-5 redaction rule
//! applies at the **tracing / logging** boundary, not at the user-error-message
//! boundary.  Callers that log a [`WalletError`] must apply the redaction
//! before emitting the structured log event; they must not rely on the error's
//! `Display` being pre-redacted.
//!
//! [`crate::error::DefiAdapterError`] differs: its messages show account and
//! contract addresses shortened to first-5-last-5, because the code that builds
//! the error shortens them.
//!
//! # Secret-material discipline
//!
//! Errors name the rejected argument, field, position or check, never its value.
//! The rule covers Display, Debug, every source in the error chain, guidance,
//! logs, MCP stderr and CLI output, including usage diagnostics.
//! No error variant carries raw secret material. Fields named `account_id`,
//! `destination`, etc. hold public identifiers only.  No variant accepts or
//! stores private key bytes, mnemonic words, raw signature bytes, or any
//! other material classified as secret.  Each field-carrying variant documents
//! the exact class of data its fields hold.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::profile::name::{
    ENROLL_SIGNER_OPTIONS, REPAIR_SIGNER_OPTIONS, bind_signer_command, enroll_signer_command,
    shell_word,
};

// ──────────────────────────────────────────────────────────────────────────────
// Top-level error enum
// ──────────────────────────────────────────────────────────────────────────────

/// Closed-set discriminator for [`WalletError::Io`] sources.
///
/// Adding a new I/O source means extending this enum. The compiler then
/// requires updating [`IoSource::wire_code`] and [`IoSource::label`], which
/// prevents a call-site typo from silently degrading to a generic wire code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IoSource {
    /// Multicall registry load from the per-profile networks TOML.
    MulticallRegistryLoad,
    /// Multicall registry save to the per-profile networks TOML.
    MulticallRegistrySave,
    /// Audit-writer file setup.
    AuditWriterSetup,
    /// Halt marker write or removal by `profile halt` and `profile resume`.
    HaltMarker,
    /// Save of a profile file, by every command that reports it with
    /// [`ProfileSaveError::to_wallet_error`](crate::profile::loader::ProfileSaveError::to_wallet_error).
    ProfileSave,
}

impl IoSource {
    /// Stable, operator-facing wire code.
    ///
    /// Never change a row in this map without recording the wire-code schema
    /// change in `CHANGELOG.md`.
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

    /// Operator-facing human label embedded in [`WalletError::Io`] display.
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

/// The unified error type for every public API in this crate.
///
/// `WalletError` groups errors by domain: a variant either wraps a
/// category-specific sub-enum or, as a struct variant, carries its fields
/// directly.
///
/// Use [`WalletError::code`] to obtain the stable wire-format code string
/// (e.g. `"validation.memo_required"`), [`WalletError::category`] for
/// programmatic category filtering, and [`WalletError::message`] for the
/// human-readable text.
///
/// The enum is `#[non_exhaustive]`, so match expressions outside this crate
/// must include a wildcard arm. This allows new top-level variants without
/// breaking external matches.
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
    /// A signed object left the wallet before this failure.
    #[error("{}. {}", .0.signed_request_message(), signed_retry(.1.ledger))]
    AfterSignedRequest(Box<Self>, SignedRequest),

    /// User-supplied input failed a validation check.
    #[error(transparent)]
    Validation(#[from] ValidationError),

    /// A network operation (RPC, Horizon) failed.
    #[error(transparent)]
    Network(#[from] NetworkError),

    /// An operator approval or attestation operation failed.
    #[error(transparent)]
    Approval(#[from] ApprovalFailure),

    /// An authentication or keyring operation failed.
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// The hardware wallet or keyring is in an unexpected state.
    #[error(transparent)]
    WalletState(#[from] WalletStateError),

    /// An XDR or protocol-level error occurred.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// A ledger-state pre-condition was not met (e.g. insufficient balance).
    #[error(transparent)]
    Ledger(#[from] LedgerError),

    /// Transaction submission was rejected or timed out.
    #[error(transparent)]
    Submission(#[from] SubmissionError),

    /// An internal invariant was violated.  If you see this, it is a bug.
    #[error(transparent)]
    Internal(#[from] InternalError),

    /// A filesystem I/O operation failed.
    ///
    /// `source_kind` is a closed-set, non-secret operator-facing discriminator for
    /// the failing I/O site. `message` is the sanitized I/O diagnostic.
    ///
    /// # Wire-code table
    ///
    /// | `source_kind` | `WalletError::code()` |
    /// |---|---|
    /// | [`IoSource::MulticallRegistryLoad`] | `io.multicall_registry_load` |
    /// | [`IoSource::MulticallRegistrySave`] | `io.multicall_registry_save` |
    /// | [`IoSource::AuditWriterSetup`] | `io.audit_writer_setup` |
    /// | [`IoSource::HaltMarker`] | `io.halt_marker` |
    /// | [`IoSource::ProfileSave`] | `io.profile_save` |
    #[error("io ({}): {message}", source_kind.label())]
    Io {
        /// Closed-set source for the failing I/O site.
        source_kind: IoSource,
        /// Sanitized human-readable I/O diagnostic.
        message: Cow<'static, str>,
    },

    /// A smart-account orchestration operation failed.
    ///
    /// Wraps `SaError` wire-code + display text so that the CLI and MCP
    /// layers can route the typed `sa.*` wire code through the shared
    /// `WalletError` envelope without introducing a circular crate dependency
    /// (`stellar-agent-core` does not depend on `stellar-agent-smart-account`).
    ///
    /// Callers construct this variant from `SaError` via:
    ///
    /// ```text
    /// WalletError::SmartAccount {
    ///     wire_code: sa_err.wire_code(),
    ///     message: sa_err.to_string(),
    /// }
    /// ```
    ///
    /// # Wire code
    ///
    /// `WalletError::code()` delegates to the `wire_code` field directly, so
    /// the CLI/MCP envelope emits `"sa.deployment_failed"` (or any other
    /// `sa.*` code) in the `"error.code"` field.
    #[error("smart-account operation failed ({wire_code}): {message}")]
    SmartAccount {
        /// Stable `SaError::wire_code()` value (e.g. `"sa.deployment_failed"`).
        ///
        /// Always `'static` because `SaError::wire_code()` is `&'static str`.
        wire_code: &'static str,
        /// Human-readable failure message from `SaError::to_string()`.
        ///
        /// Pre-redacted at the call site (no secret material).
        message: String,
    },

    /// Operator policy refused the operation.
    ///
    /// Carried by the spending-window reservation write, which re-applies the
    /// governing criterion's comparison under its own lock against the state
    /// on disk at that moment, and refuses a submission the window can no
    /// longer admit.
    ///
    /// # Wire code
    ///
    /// [`WalletError::code`] returns [`crate::policy::DenyReason::wire_code`],
    /// so the refusal names the same `policy.deny.*` code the gate names for
    /// the same reason.
    ///
    /// # Display
    ///
    /// The `Display` text carries the wire code and
    /// [`crate::policy::DenyReason::retry_hint`], and nothing else. The
    /// structured reason is rendered by each surface, which applies its own
    /// redaction before the payload crosses that surface's boundary: a
    /// `DenyReason` may carry account identifiers, and a `Display` that
    /// serialised them would place them in every log line and every generic
    /// error renderer unredacted. A surface that knows which verb it is
    /// reporting for names it, the way the policy gate's own refusal does.
    #[error(
        "this operation was denied by operator policy ({}){}",
        reason.wire_code(),
        reason.retry_hint()
    )]
    PolicyDenied {
        /// The typed denial, as the governing criterion produced it.
        reason: Box<crate::policy::DenyReason>,
    },
}

/// The top-level category of a [`WalletError`].
///
/// Returned by [`WalletError::category`] for programmatic filtering without
/// needing to match on error variants or parse the wire code string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// User-supplied input validation failure.
    Validation,
    /// Network connectivity or RPC failure.
    Network,
    /// Operator approval or attestation failure.
    Approval,
    /// Keyring or signing authentication failure.
    Auth,
    /// Hardware wallet or keyring state error.
    WalletState,
    /// XDR / Soroban protocol error.
    Protocol,
    /// On-chain ledger-state pre-condition failure.
    Ledger,
    /// Transaction submission failure.
    Submission,
    /// Internal invariant violation.
    Internal,
    /// Filesystem I/O failure.
    Io,
    /// Smart-account orchestration failure (`sa.*` wire code).
    SmartAccount,
    /// Operator policy refusal (`policy.deny.*` wire code).
    Policy,
}

impl WalletError {
    /// Returns the stable wire-format error code for this error.
    ///
    /// The code is a `<category>.<subcode>` string in lowercase snake_case,
    /// for example `"validation.memo_required"` or `"network.rpc_timeout"`.
    /// The string is `'static`; no allocation occurs.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::error::{WalletError, NetworkError};
    ///
    /// let err = WalletError::Network(NetworkError::FriendbotMainnetForbidden);
    /// assert_eq!(err.code(), "network.friendbot_mainnet_forbidden");
    /// ```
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
            // Delegates to the SaError wire code stored at construction time.
            // The wire code is &'static str from SaError::wire_code(); the
            // WalletError::SmartAccount variant stores a copy so that no
            // circular crate dependency is required.
            Self::SmartAccount { wire_code, .. } => wire_code,
            Self::PolicyDenied { reason } => reason.wire_code(),
        }
    }

    /// Returns the [`ErrorCategory`] for this error.
    ///
    /// Useful for downstream filtering by broad domain without matching on
    /// inner variants.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::error::{WalletError, ValidationError, ErrorCategory};
    ///
    /// let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
    /// assert_eq!(err.category(), ErrorCategory::Validation);
    /// ```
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

    /// The error to classify, without retry guidance.
    #[must_use]
    pub fn inner(&self) -> &Self {
        match self {
            Self::AfterSignedRequest(error, _) => error,
            _ => self,
        }
    }

    /// The signed request whose identifiers and retry guidance belong to this error.
    #[must_use]
    pub fn signed_request(&self) -> Option<&SignedRequest> {
        match self {
            Self::AfterSignedRequest(_, request) => Some(request),
            _ => None,
        }
    }

    /// Preserves the first signed request across later failures.
    #[must_use]
    pub fn after_signed_request(self, ledger: Option<u32>) -> Self {
        match self {
            Self::AfterSignedRequest(..) => self,
            _ => Self::AfterSignedRequest(
                Box::new(self),
                SignedRequest {
                    ledger,
                    envelope_hash: None,
                },
            ),
        }
    }

    /// The diagnostic before the shared advice, including across error mappings.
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
            Self::Submission(SubmissionError::RecordUnavailable { detail }) => {
                format!("the submission could not be durably recorded: {detail}")
            }
            Self::Submission(SubmissionError::ReceiptStoreUnreadable { detail }) => {
                format!("the submission receipt store could not be read: {detail}")
            }
            other => other.to_string(),
        }
    }

    /// Returns the human-readable error message.
    ///
    /// This is a thin wrapper over [`std::string::ToString::to_string`]
    /// (which delegates to [`std::fmt::Display`]) provided for API symmetry
    /// with [`WalletError::code`] and [`WalletError::category`].
    /// Capture it once per emitted error response if the same message is
    /// needed in multiple output fields.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::error::{WalletError, LedgerError};
    ///
    /// let err = WalletError::Ledger(LedgerError::InsufficientBalance {
    ///     asset: "XLM".to_owned(),
    ///     have: "1.0".to_owned(),
    ///     need: "5.0".to_owned(),
    /// });
    /// assert!(err.message().contains("XLM"));
    /// ```
    #[must_use]
    pub fn message(&self) -> String {
        self.to_string()
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Approval errors
// ──────────────────────────────────────────────────────────────────────────────

/// A failure to validate, authorize, or persist an operator approval.
///
/// Each variant carries a non-secret operator diagnostic as plain text.
/// Store errors receive contextual mappings at each call site.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApprovalFailure {
    /// No retained approval has the requested public nonce.
    ///
    /// # Wire code
    ///
    /// `"approval.unknown"`.
    #[error("No retained approval has this approval ID.")]
    Unknown,
    /// The pending approval does not exist.
    ///
    /// # Wire code
    ///
    /// `"approval.not_found"`.
    #[error("{detail}")]
    NotFound {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The durable approval has been revoked.
    ///
    /// # Wire code
    ///
    /// `"approval.revoked"`.
    #[error("{detail}")]
    Revoked {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The pending approval has expired.
    ///
    /// # Wire code
    ///
    /// `"approval.expired"`.
    #[error("{detail}")]
    Expired {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The pending approval already carries an attestation.
    ///
    /// # Wire code
    ///
    /// `"approval.already_attested"`.
    #[error("{detail}")]
    AlreadyAttested {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The caller cannot authorize this pending approval.
    ///
    /// # Wire code
    ///
    /// `"approval.user_mismatch"`.
    #[error("{detail}")]
    UserMismatch {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The system clock cannot supply an approval timestamp.
    ///
    /// # Wire code
    ///
    /// `"approval.clock_error"`.
    #[error("{detail}")]
    ClockError {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval digest is not valid SHA-256 hexadecimal text.
    ///
    /// # Wire code
    ///
    /// `"approval.sha256_hex_error"`.
    #[error("{detail}")]
    Sha256HexError {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The attestation key is not valid base64.
    ///
    /// # Wire code
    ///
    /// `"approval.key_decode_failed"`.
    #[error("{detail}")]
    KeyDecodeFailed {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The attestation key has an invalid length.
    ///
    /// # Wire code
    ///
    /// `"approval.key_length_error"`.
    #[error("{detail}")]
    KeyLengthError {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval belongs to another profile or network.
    ///
    /// # Wire code
    ///
    /// `"approval.binding_mismatch"`.
    #[error("{detail}")]
    BindingMismatch {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval grant cannot be persisted.
    ///
    /// # Wire code
    ///
    /// `"approval.grant_persist"`.
    #[error("{detail}")]
    GrantPersist {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The pending approval kind cannot be attested on this path.
    ///
    /// # Wire code
    ///
    /// `"approval.wrong_kind"`.
    #[error("{detail}")]
    WrongKind {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The operator has rejected this approval.
    ///
    /// # Wire code
    ///
    /// `"approval.rejected"`.
    #[error("{detail}")]
    Rejected {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval has already been consumed.
    ///
    /// # Wire code
    ///
    /// `"approval.consumed"`.
    #[error("{detail}")]
    Consumed {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The attestation cannot be recorded.
    ///
    /// # Wire code
    ///
    /// `"approval.record_failed"`.
    #[error("{detail}")]
    RecordFailed {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The process identity cannot be derived.
    ///
    /// # Wire code
    ///
    /// `"approval.uid_unavailable"`.
    #[error("{detail}")]
    UidUnavailable {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The operator declines the pending approval.
    ///
    /// # Wire code
    ///
    /// `"approval.denied"`.
    #[error("{detail}")]
    Denied {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval store directory cannot be resolved.
    ///
    /// # Wire code
    ///
    /// `"approval.store_dir_error"`.
    #[error("{detail}")]
    StoreDirError {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval store permissions are invalid.
    ///
    /// # Wire code
    ///
    /// `"approval.permission_denied"`.
    #[error("{detail}")]
    PermissionDenied {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval nonce has an invalid length.
    ///
    /// # Wire code
    ///
    /// `"approval.invalid_nonce_length"`.
    #[error("{detail}")]
    InvalidNonceLength {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// Another writer holds the approval store lock.
    ///
    /// # Wire code
    ///
    /// `"approval.writer_locked"`.
    #[error("{detail}")]
    WriterLocked {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The approval store cannot be opened.
    ///
    /// # Wire code
    ///
    /// `"approval.store_open_failed"`.
    #[error("{detail}")]
    StoreOpenFailed {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// Expired approvals cannot be collected.
    ///
    /// # Wire code
    ///
    /// `"approval.gc_failed"`.
    #[error("{detail}")]
    GcFailed {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The presented attestation does not prove the approval record: it does
    /// not verify, it covers a different subject, or its version does not
    /// cover the approval's kind and lifetime.
    ///
    /// # Wire code
    ///
    /// `"approval.attestation_invalid"`.
    #[error("{detail}")]
    AttestationInvalid {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The pending approval's envelope does not decode, or the stored digest
    /// is not the digest of the stored envelope, so no surface can show what
    /// an attestation would approve.
    ///
    /// # Wire code
    ///
    /// `"approval.entry_inconsistent"`.
    #[error("{detail}")]
    EntryInconsistent {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The protected record of spent rule approvals cannot be used.
    #[error(
        "the record of spent rule approvals is unavailable ({reason}); the rule was not installed"
    )]
    SpentRecordUnavailable {
        /// A fixed description of the failed operation, without the stored value.
        reason: &'static str,
    },
    /// The operator credential behind a remote approval or a remote-approval
    /// request is not authorized at this check: its ID is absent from the
    /// profile's current `[remote_approval] allowed_credentials` list, or the
    /// operator-credential store holds no record for it.
    ///
    /// # Wire code
    ///
    /// `"approval.operator_credential_revoked"`.
    #[error("{detail}")]
    OperatorCredentialRevoked {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// The current remote-approval authorization cannot be established: the
    /// profile or the operator-credential store cannot be read, remote
    /// approval is disabled or absent, or the profile's chain or relying
    /// party ID differs from the one the caller serves. A remote approval or
    /// request refuses rather than relying on an earlier copy.
    ///
    /// # Wire code
    ///
    /// `"approval.remote_authorization_unavailable"`.
    #[error("{detail}")]
    RemoteAuthorizationUnavailable {
        /// Non-secret operator-facing diagnostic.
        detail: String,
    },
    /// A protected consent lacks a verified WebAuthn assertion from an approval
    /// credential in the owner-signed policy: a terminal, local-HMAC or
    /// remote approval reached a protected profile.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_required"`.
    #[error("{}", Self::PRESENCE_REQUIRED)]
    PresenceRequired,
    /// A presence assertion is malformed, names a credential the
    /// signed policy does not list, or fails a signature, challenge, origin
    /// or flag check.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_invalid"`.
    #[error("{}", Self::PRESENCE_INVALID)]
    PresenceInvalid,
    /// The consent details a page renders differ from the current entry or
    /// policy: when a protected challenge is requested or its assertion
    /// returns, and when an approval on standard testnet arrives from the
    /// local or remote inbox with a view digest that is absent or is not the
    /// digest of the current entry. Nothing is attested.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_changed"`.
    #[error("{}", Self::PRESENCE_CHANGED)]
    PresenceChanged,
    /// The presence challenge's deadline has passed on either clock, or the
    /// wall clock moved before its issue time.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_expired"`.
    #[error("{}", Self::PRESENCE_EXPIRED)]
    PresenceExpired,
    /// No outstanding presence challenge matches the request.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_consumed"`.
    #[error("{}", Self::PRESENCE_CONSUMED)]
    PresenceConsumed,
    /// The current owner-signed protected policy cannot be loaded and
    /// verified, lists no approval credential, or differs from the policy the
    /// ceremony bound.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_policy_unavailable"`.
    #[error("{}", Self::PRESENCE_POLICY_UNAVAILABLE)]
    PresencePolicyUnavailable,
    /// Another request holds a lock this one needs, through the final retry.
    ///
    /// The lock is the policy-state lock, before the pin freshness check of
    /// the current owner-signed protected policy, the write lock of the
    /// credential store, before the counter of a verified passkey is
    /// recorded, or the lock of the pending-approval store. The request
    /// approves nothing. A completion that meets the lock leaves the recorded
    /// approval, and the next request completes it.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_policy_busy"`.
    #[error("{}", Self::PRESENCE_POLICY_BUSY)]
    PresencePolicyBusy,
    /// A signed-origin listener's identity names a policy digest or
    /// certificate pin other than the current owner-signed policy's.
    ///
    /// # Wire code
    ///
    /// `"approval.listener_policy_stale"`.
    #[error("{}", Self::LISTENER_POLICY_STALE)]
    ListenerPolicyStale,
    /// The leaf certificate a signed-origin listener would serve does not
    /// match the certificate pin of the owner-signed policy.
    ///
    /// # Wire code
    ///
    /// `"approval.cert_pin_mismatch"`.
    #[error(
        "The served certificate does not match the owner-signed pin; install the pinned certificate or sign a new pin."
    )]
    CertPinMismatch,
    /// The profile's remote approval `rp_id` is not the host of the
    /// owner-signed approval origin.
    ///
    /// # Wire code
    ///
    /// `"approval.origin_profile_mismatch"`.
    #[error(
        "The profile's remote approval rp_id is not the host of the owner-signed approval origin."
    )]
    OriginProfileMismatch,
    /// A local consent page or command ceremony reached a protected consent
    /// whose owner-signed policy names an approval origin, where only the
    /// signed origin serves consent.
    ///
    /// # Wire code
    ///
    /// `"approval.origin_signed_remote"`.
    #[error("{}", Self::ORIGIN_SIGNED_REMOTE)]
    OriginSignedRemote,
    /// Another approval listener holds the remote approval socket.
    ///
    /// # Wire code
    ///
    /// `"approval.listener_busy"`.
    #[error(
        "Another approval listener holds the remote approval socket; approve in the running inbox."
    )]
    ListenerBusy,
    /// A configured TLS field is absent or unusable.
    #[error("Remote approval TLS configuration is unavailable: {detail}")]
    RemoteTlsUnavailable {
        /// The affected configuration field and its non-secret problem.
        detail: String,
    },
    /// No local browser with WebAuthn user verification can run the
    /// ceremony.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_browser_required"`.
    #[error("{}", Self::PRESENCE_BROWSER_REQUIRED)]
    PresenceBrowserRequired,
    /// The presence ceremony cannot start or complete.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_unavailable"`.
    #[error("{}", Self::PRESENCE_UNAVAILABLE)]
    PresenceUnavailable,
    /// The operator canceled the presence ceremony.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_canceled"`.
    #[error("{}", Self::PRESENCE_CANCELED)]
    PresenceCanceled,
    /// A remote approval surface without a signed approval origin reached a
    /// protected consent.
    ///
    /// # Wire code
    ///
    /// `"approval.presence_remote_unsupported"`.
    #[error("{}", Self::PRESENCE_REMOTE_UNSUPPORTED)]
    PresenceRemoteUnsupported,
    /// Delivery evidence is unavailable; storage recovery retains the approval.
    ///
    /// The approval ends by expiry or revocation. Another ceremony refuses `approval.already_attested`.
    #[error(
        "delivery of this approval's consent row (generation {generation}, row {sequence}) cannot be confirmed"
    )]
    ConsentUndelivered {
        /// The queue generation of the consent row.
        generation: u64,
        /// The row's position in that generation.
        sequence: u64,
    },
    /// Every retained consent evidence slot is occupied.
    #[error("Consent evidence capacity is full; retry after an existing approval ends.")]
    EvidenceCapacity,
}

impl ApprovalFailure {
    /// Returns the stable approval wire code.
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
    const PRESENCE_CANCELED: &'static str =
        "Protected consent is canceled; no approval is recorded.";
    const PRESENCE_REMOTE_UNSUPPORTED: &'static str = "Protected consent uses the local passkey page; remote approval requires a signed approval origin.";

    /// The fixed message of a presence refusal, the text its `Display`
    /// renders; `None` for every other failure.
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

// ──────────────────────────────────────────────────────────────────────────────
// Validation errors: support types
// ──────────────────────────────────────────────────────────────────────────────

/// The kind of entity (signer or policy) that exceeded the per-rule cap.
///
/// Carried by [`ValidationError::ContextRuleCapsExceeded`]. Both variants emit
/// the shared wire code `"validation.context_rule_caps_exceeded"`, while
/// `kind` enters the `Display` message to identify which cap failed.
///
/// Distinguishes the two OZ per-rule hard limits: `MAX_SIGNERS = 15` and
/// `MAX_POLICIES = 5` (OpenZeppelin Stellar contracts v0.7.2,
/// `smart_account/mod.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CapKind {
    /// The per-rule signer cap was exceeded (`MAX_SIGNERS = 15`).
    Signer,
    /// The per-rule policy cap was exceeded (`MAX_POLICIES = 5`).
    Policy,
}

// ──────────────────────────────────────────────────────────────────────────────
// Validation errors
// ──────────────────────────────────────────────────────────────────────────────

/// What a [`ValidationError::AddressInvalid`] refusal names: an argument or
/// field that must hold a Stellar account address, or a fixed sentence that
/// describes a failed check and the form it expects.
///
/// It never holds the rejected value. [`Self::argument`] renders the name
/// with the expected account-address form; [`Self::check`] renders its
/// sentence as written, because a check on a hex id, a symbol, a rule id, or
/// a contract address expects a form other than a `G...` or `M...` strkey.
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
    /// An argument or field that must hold a `G...` or `M...` account
    /// address, such as `--destination` or `op_source`.
    #[must_use]
    pub fn argument(name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            text: name.into(),
            form: AddressFieldForm::Argument,
        }
    }

    /// A fixed sentence that names the argument or the check and states the
    /// expected form, such as `--salt must be a 64-char lowercase hex string`.
    #[must_use]
    pub fn check(sentence: impl Into<Cow<'static, str>>) -> Self {
        Self {
            text: sentence.into(),
            form: AddressFieldForm::Check,
        }
    }

    /// The stored argument name or complete check sentence.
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

/// Errors arising from user-supplied input validation.
///
/// These are returned before any network call or signing operation when the
/// inputs provided by the user or calling code do not satisfy the requirements
/// of the requested operation.
///
/// # Secret-material policy
///
/// No field in any variant carries secret material or a value the wallet
/// rejected. A refusal of caller input names the argument, the field, or the
/// check; the `String` fields that remain hold public data the wallet
/// accepted (destination account IDs, asset codes, rule identifiers).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// An input field is empty after trimming whitespace.
    #[error("`{field}` must not be empty")]
    EmptyInput {
        /// The field name, never its rejected value.
        field: &'static str,
    },
    /// A closed refusal of a contract payment.
    #[error(transparent)]
    SacPayment(#[from] crate::sac_payment::SacPaymentError),

    /// The verified policy's installation bindings do not match the selected profile.
    #[error("profile.protections_enablement_invalid: {binding}")]
    ProtectionsEnablementInvalid {
        /// The mismatched binding, without secret material.
        binding: &'static str,
    },

    /// A protected profile names no usable oracle endpoint.
    ///
    /// Protected-profile enablement and protected writes (on mainnet and on
    /// protected testnet profiles) require `oracle_provider_url` with a
    /// matching `providers.oracle` record, so an endpoint of another operator
    /// can confirm what the primary endpoint reports. The profile loader checks
    /// the record itself: its host, its operator, and its independence
    /// assertion.
    ///
    /// # Wire code
    ///
    /// `"profile.protected_oracle_required"`.
    #[error("{}", gap.text())]
    ProtectedOracleRequired {
        /// What the profile lacks.
        gap: ProtectedOracleGap,
    },
    /// The amount has no asset code (e.g. `"100"` instead of `"100 XLM"`).
    #[error("amount must be a decimal number, a space and the asset code (e.g. '100 XLM')")]
    AmountUnitsRequired,

    /// The amount string exceeds the seven-decimal-place precision allowed by
    /// the Stellar protocol.
    ///
    /// `field` names the amount argument or field, never the rejected value.
    #[error("{field} exceeds the maximum precision of 7 decimal places")]
    AmountPrecisionExceeded {
        /// The amount argument or field. Values never appear.
        field: Cow<'static, str>,
    },

    /// A destination account requires a memo but none was provided.
    ///
    /// `destination` holds the public account ID (`G…`) of the destination
    /// account that requires the memo.
    #[error("destination '{destination}' requires a memo but none was provided")]
    MemoRequired {
        /// The public account ID (`G…`) of the destination that requires a memo.
        destination: String,
    },

    /// The supplied memo is not valid for its memo type.
    ///
    /// `memo_type` is fixed text naming the memo type and the check it failed
    /// (e.g. `"HASH (must be exactly 64 hex characters)"`); the memo itself
    /// never appears.
    #[error("memo type '{memo_type}' is not valid for this operation")]
    MemoInvalidType {
        /// The memo type and the failed check, as fixed text.
        memo_type: Cow<'static, str>,
    },

    /// More than one memo variant was supplied simultaneously.
    ///
    /// Stellar transactions carry at most one memo.  The four memo variants
    /// (`text`, `id`, `hash`, `return`) are mutually exclusive; providing two
    /// or more at once is a validation error.
    ///
    /// # Wire code
    ///
    /// `"validation.memo_mutually_exclusive"`.
    #[error("at most one memo variant may be provided; multiple memo fields were set")]
    MemoMutuallyExclusive,

    /// A text memo holds a control character (C0, DEL or C1) or a
    /// bidirectional override or isolate (U+202A to U+202E, U+2066 to U+2069).
    ///
    /// `code_point` names the first such character as `U+XXXX`; the memo
    /// itself is not echoed.
    ///
    /// # Wire code
    ///
    /// `"validation.memo_control_character"`.
    #[error(
        "memo text holds the control character {code_point}; control and \
         bidirectional-override characters are refused"
    )]
    MemoControlCharacter {
        /// The first refused character, as `U+XXXX`.
        code_point: String,
    },

    /// A Stellar address or an address-shaped argument cannot be parsed.
    ///
    /// `field` names the argument or describes the check, never the rejected
    /// value. An argument renders with the expected `G...` or `M...` form; a
    /// check renders its own sentence, which states the form it expects.
    #[error("{field}")]
    AddressInvalid {
        /// The argument or the fixed check sentence. Values never appear.
        field: AddressField,
    },

    /// An asset descriptor cannot be parsed.
    ///
    /// `field` names the argument or check, never the rejected value.
    #[error("{field} is not a valid asset descriptor")]
    AssetInvalid {
        /// The argument, field, or fixed check description. Values never appear.
        field: Cow<'static, str>,
    },

    /// The requested profile is absent from the wallet configuration.
    #[error(
        "the requested profile was not found in the wallet configuration; `stellar-agent profile list` shows the profiles"
    )]
    ProfileNotFound,

    /// An amount string failed numeric parsing.
    ///
    /// `field` names the amount argument or field (e.g. `"--amount"`), never
    /// the rejected value.
    ///
    /// This variant covers syntactic invalidity.  For semantic invalidity
    /// (precision exceeded, out of range) see [`ValidationError::AmountPrecisionExceeded`]
    /// and [`ValidationError::AmountOutOfRange`].
    #[error("{field} could not be parsed as a valid amount")]
    AmountMalformed {
        /// The amount argument or field. Values never appear.
        field: Cow<'static, str>,
    },

    /// An amount label differs from the unit required by its asset.
    ///
    /// The supplied unit is not shown; `expected` is the code of the asset
    /// the wallet accepted.
    #[error("{field} has the wrong unit; expected unit '{expected}'")]
    AmountUnitMismatch {
        /// The amount argument or field. Values never appear.
        field: Cow<'static, str>,
        /// The unit required by the parsed asset.
        expected: String,
    },

    /// An amount or a fee is below the least value a ledger accepts.
    #[error("{field} is below the minimum of {minimum_stroops} stroops")]
    AmountBelowMinimum {
        /// The amount or fee argument or field. Values never appear.
        field: Cow<'static, str>,
        /// The least accepted value.
        minimum_stroops: u32,
    },

    /// An amount is outside the representable `i64` stroop range.
    ///
    /// Reserved for **parse-level overflow** only: the numeric value
    /// cannot fit in the on-wire `i64` stroop type.  Semantic-domain
    /// rejections (e.g. a payment operation that requires a positive
    /// amount, or a fee that exceeds a policy cap) must use a distinct
    /// variant, not this one; do not recycle `AmountOutOfRange` for domain
    /// checks or the stable wire code `validation.amount_out_of_range`
    /// loses its parse-level semantics.
    ///
    /// `field` names the amount argument or field, never the rejected value.
    #[error("{field} is outside the representable i64 stroop range")]
    AmountOutOfRange {
        /// The amount argument or field. Values never appear.
        field: Cow<'static, str>,
    },

    /// The `--output` flag value is not a recognised output format.
    ///
    /// Accepted values are `"json"` and `"table"` (case-insensitive); the
    /// rejected value is not shown.
    ///
    /// This variant is produced by [`crate::envelope::OutputFormat::parse`]
    /// when the supplied string does not match a known format.  It is also
    /// the code emitted in an error envelope when a CLI flag value is
    /// rejected before the command runs.
    #[error("the output format is not recognised; accepted values are 'json' and 'table'")]
    OutputFormatInvalid,

    /// A plugin name failed audit-log construction validation.
    ///
    /// `reason` is a stable, non-secret diagnostic selected by the validator.
    /// Plugin names are limited to 1-64 characters from `[a-z0-9_-]` so they
    /// cannot inject JSON, line breaks, or additional audit-log tool segments.
    #[error("plugin name is invalid: {reason}")]
    InvalidPluginName {
        /// Stable validation reason.
        reason: String,
    },

    /// An external-only context rule was rejected because it lacks a
    /// delegated (ed25519) fallback signer.
    ///
    /// A rule whose signers are exclusively external (WebAuthn passkey
    /// and/or raw Ed25519) with no delegated ed25519 fallback is permanently
    /// inaccessible if the authenticator device or external signing key is
    /// lost (a WebAuthn credential's RP-ID binding is irrecoverable; a raw
    /// Ed25519 external signer has no keyring-backed recovery path either).
    ///
    /// The operator must either add a `--signer-delegated` entry or pass
    /// `--accept-no-delegated-fallback` to explicitly acknowledge the risk.
    ///
    /// # Wire code
    ///
    /// `"validation.passkey_only_rule_no_delegated_fallback"`.
    #[error(
        "external-only rule refused: {credential_count} WebAuthn passkey and/or raw Ed25519 \
         signer(s), no delegated fallback signer; pass --accept-no-delegated-fallback to \
         acknowledge the risk"
    )]
    PasskeyOnlyRuleNoDelegatedFallback {
        /// Number of external (WebAuthn passkey and/or raw Ed25519) signers
        /// that would be the sole signers.
        credential_count: usize,
    },

    /// A per-rule cap was exceeded: adding the requested signer or policy
    /// would push the rule over the OZ on-chain hard limit.
    ///
    /// The CLI orchestration layer refuses cap-exceeding operations
    /// fail-closed, before the simulate/submit cycle reaches the contract.
    /// The on-chain panic discriminants `TooManySigners = 3010` and
    /// `TooManyPolicies = 3011` (OpenZeppelin Stellar contracts v0.7.2,
    /// `smart_account/mod.rs`)
    /// remain the authoritative last-line defence if the CLI check is
    /// bypassed (e.g. concurrent on-chain mutation between fetch and submit).
    ///
    /// `kind` identifies which cap was exceeded. `attempted` is the total
    /// count the operation would produce (one past the current count).
    /// `max` is the OZ canonical cap value.
    ///
    /// # Wire code
    ///
    /// `"validation.context_rule_caps_exceeded"`.
    #[error(
        "context rule cap exceeded: cannot add {kind:?} #{attempted} (current cap: {max}); \
         alternative: create a new rule with the additional {kind:?}, then delete the old \
         rule, or use the rule-rotation pattern"
    )]
    ContextRuleCapsExceeded {
        /// Which cap was exceeded: signer (`MAX_SIGNERS = 15`) or policy
        /// (`MAX_POLICIES = 5`). OpenZeppelin Stellar contracts v0.7.2,
        /// `smart_account/mod.rs`.
        kind: CapKind,
        /// The count the operation would produce (current count + 1).
        attempted: u32,
        /// The OZ canonical per-rule hard cap.
        max: u32,
    },

    /// An XDR argument supplied by the operator failed base64 decode or XDR
    /// parse.
    ///
    /// `arg` is the CLI flag name (e.g. `"install-param"`).  `reason` is a
    /// non-secret diagnostic from the XDR library.
    ///
    /// Covers base64-encoded binary XDR arguments under its own fixed wire
    /// code.
    ///
    /// # Wire code
    ///
    /// `"validation.xdr_argument_malformed"`.
    #[error("XDR argument '--{arg}' malformed: {reason}")]
    XdrArgumentMalformed {
        /// The CLI flag name that carried the malformed XDR value
        /// (e.g. `"install-param"`).  Never contains secret material.
        arg: String,
        /// Non-secret diagnostic from the XDR library (e.g.
        /// `"base64 decode failed"`, `"unexpected end of input"`).
        reason: String,
    },

    /// The session-rule `valid_until - current_ledger` horizon exceeds the
    /// per-profile maximum.
    ///
    /// `rule_id_or_pending = None` on the `install_rule` path (the rule has
    /// not been created yet); `Some(id)` on the `update_valid_until` path
    /// (post-install update).
    ///
    /// The default maximum horizon is
    /// `stellar_agent_smart_account::managers::rules::DEFAULT_SESSION_RULE_HORIZON_LEDGERS`
    /// (1000 ledgers ≈ 80 minutes at 5 s ledger times).
    /// Operators may raise it via `session_rule_max_horizon_ledgers` in their
    /// profile TOML, up to the safety cap
    /// `stellar_agent_smart_account::managers::rules::UPPER_BOUND_HORIZON_LEDGERS`
    /// (10,000 ledgers; about 13.9 hours at 5 seconds per ledger).
    ///
    /// The OZ on-chain contract (`smart_account/storage.rs`) only
    /// rejects `valid_until < current_ledger` (`PastValidUntil = 3005`).
    /// There is **no on-chain max-horizon cap**; this is a wallet-side
    /// orchestration discipline to bound the in-flight envelope race window.
    ///
    /// # Wire code
    ///
    /// `"validation.session_rule_horizon_exceeded"`.
    #[error(
        "session-rule horizon exceeded: requested {requested_horizon} ledgers \
         exceeds max {max_horizon} (per-profile `session_rule_max_horizon_ledgers`); \
         lower the --valid-until value or override the profile cap"
    )]
    SessionRuleHorizonExceeded {
        /// `None` when the rule has not yet been installed (install path);
        /// `Some(id)` when the rule already exists (update path).
        rule_id_or_pending: Option<u32>,
        /// The computed `valid_until - current_ledger` horizon in ledgers.
        requested_horizon: u32,
        /// The effective maximum horizon in ledgers (profile override if set,
        /// otherwise `DEFAULT_SESSION_RULE_HORIZON_LEDGERS = 1000`).
        max_horizon: u32,
    },

    /// A multicall bundle was empty.
    #[error("multicall bundle must contain at least one invocation")]
    BundleEmpty,

    /// A multicall bundle exceeds the supported wallet maximum.
    #[error("bundle too large: got {got}, max {max} (configured MULTICALL_BUNDLE_CAP)")]
    BundleTooLarge {
        /// Number of invocations supplied.
        got: usize,
        /// Maximum supported invocation count.
        max: u32,
    },

    /// A fee mode was parsed but is not supported by the current command.
    #[error("unsupported fee mode '{mode}': {reason}")]
    UnsupportedFeeMode {
        /// Parsed or user-supplied fee mode.
        mode: String,
        /// Non-secret remediation text.
        reason: String,
    },

    /// The `--use-oz-relayer` opt-in was set but relayer submission is not
    /// implemented in this build.
    ///
    /// The wallet emits an AGPL-3.0 disclosure banner to stderr at opt-in
    /// time and then returns this error to decline the operation.  The default
    /// in-process submission path requires no external relayer dependency; the
    /// operator should re-run without `--use-oz-relayer`.
    ///
    /// # Wire code
    ///
    /// `"validation.relayer_not_implemented"`.
    #[error(
        "relayer submission is not implemented in this build; \
         re-run without --use-oz-relayer to use the default in-process path"
    )]
    RelayerNotImplemented,

    /// The `--valid-until` argument could not be parsed as `none` or a `u32`
    /// ledger sequence. The rejected value is not shown.
    ///
    /// Distinct from [`ValidationError::AddressInvalid`]: `--valid-until`
    /// accepts a ledger sequence or the literal `"none"`; it is not an
    /// address; routing parse failures through `AddressInvalid` produces a
    /// misleading wire code.
    ///
    /// # Wire code
    ///
    /// `"validation.valid_until_invalid"`.
    #[error("--valid-until is not 'none' or a valid u32 ledger sequence")]
    ValidUntilInvalid,

    /// A component configuration value could not be parsed or resolved.
    ///
    /// `component` names the subsystem or flag whose configuration failed
    /// (e.g. `"ContextRuleManager"`, `"rpc_url"`).  `reason` is a non-secret
    /// diagnostic string.
    ///
    /// Distinct from [`ValidationError::AddressInvalid`]: this covers
    /// construction-time configuration errors (manager init, URL parse, profile
    /// resolution) that are not address-parsing failures.
    /// It also covers a caller-supplied limit, such as a submit timeout, that cannot be represented.
    ///
    /// # Wire code
    ///
    /// `"validation.config_invalid"`.
    #[error("configuration invalid for '{component}': {reason}")]
    ConfigInvalid {
        /// The subsystem or flag whose configuration is invalid.
        component: &'static str,
        /// Non-secret diagnostic string.
        reason: String,
    },

    /// The rule name exceeds the OZ on-chain maximum length.
    ///
    /// `name_len` is the byte length of the supplied name. `max` is the
    /// OZ canonical cap (`MAX_NAME_SIZE = 20` bytes, OpenZeppelin Stellar
    /// contracts v0.7.2, `smart_account/mod.rs`).
    ///
    /// The on-chain enforcement (`SmartAccountError::NameTooLong = 3015`,
    /// `smart_account/mod.rs`) is the authoritative last-line defence.
    /// This pre-flight check gives the operator an actionable error before
    /// the simulate/submit cycle.
    ///
    /// # Wire code
    ///
    /// `"validation.rule_name_too_long"`.
    #[error("rule name is {name_len} bytes, exceeding the OZ maximum of {max} bytes")]
    RuleNameTooLong {
        /// Byte length of the supplied name.
        name_len: usize,
        /// OZ canonical maximum byte length (`MAX_NAME_SIZE = 20`).
        max: usize,
    },

    /// The audit log file to verify does not exist at the supplied path.
    ///
    /// Nothing has been written to the audit log yet, or the log path is incorrect.
    /// `audit verify` produces this validation-class error for its positional
    /// `LOG_PATH`, with the `audit.log_not_found` wire code.
    ///
    /// # Wire code
    ///
    /// `"audit.log_not_found"`.
    #[error(
        "log_path must name an existing audit log file; choose an existing file and retry audit verify."
    )]
    AuditLogNotFound,

    /// A mainnet profile names no RPC endpoint.
    ///
    /// Mainnet has no default endpoint, because no provider is implied. The
    /// profile loader, `profile migrate`, and `profile init` raise this
    /// refusal: the first two for a mainnet profile file without `rpc_url`,
    /// and `init` for `--network mainnet` without `--rpc-url`.
    ///
    /// # Wire code
    ///
    /// `"validation.mainnet_rpc_url_required"`.
    #[error(
        "the mainnet profile requires an explicit RPC endpoint; set rpc_url in the profile file, or pass --rpc-url to profile init"
    )]
    MainnetRpcUrlRequired,

    /// A provider attestation requires correction in the profile file.
    #[error("profile '{name}': {source}")]
    ProviderAttestationInvalid {
        /// Profile name supplied by the caller.
        name: String,
        /// Static field name and repair text, with no rejected values.
        #[source]
        source: crate::profile::schema::ProviderAttestationError,
    },

    /// A profile-creation command refuses a destination that is occupied or
    /// cannot be inspected.
    ///
    /// `stellar-agent profile init` never replaces an existing `<name>.toml`.
    /// It keeps a file whose bytes equal the one it would write, so the same
    /// command can finish an interrupted setup, and refuses any other content.
    /// A file or place that cannot be read counts as different, so this error
    /// proves neither that a file exists nor that its content differs. The
    /// comparison runs before any write, and again when the no-clobber write of
    /// `stellar_agent_core::profile::loader::save_new_or_equal_to_dir` finds a
    /// file. An enrollment that stopped after it pinned the signer's
    /// address leaves such content: `stellar-agent profile enroll-signer`
    /// finishes it. Otherwise the operator chooses a different `--profile` name,
    /// or checks the file before removing it.
    ///
    /// # Wire code
    ///
    /// `"validation.profile_already_exists"`.
    #[error(
        "a file for this profile already exists with other content, or the place of the file cannot be read; if only its signer is missing, run `stellar-agent profile enroll-signer --profile NAME --secret-env SIGNER_SEED`, otherwise choose a different --profile name, or check the file before you remove it"
    )]
    ProfileAlreadyExists,

    /// The audit log and policy window of the new profile name belong to
    /// another profile, because both names reduce to one file stem.
    ///
    /// Wire code: `validation.profile_state_name_taken`.
    #[error(
        "profile `{other}` already uses the state files this name would use; choose another --profile name"
    )]
    ProfileStateNameTaken {
        /// The profile that uses the state files.
        other: String,
    },

    /// Another command holds the lock of the profile file, so this write did not
    /// happen. Earlier writes of the same command stay.
    ///
    /// Wire code: `profile.busy`.
    #[error("{PROFILE_BUSY_REASON}; run the command again")]
    ProfileBusy,

    /// A pin found another signer address in the profile file and kept it.
    ///
    /// Wire code: `profile.signer_already_pinned`.
    #[error(
        "the profile already names another signer; see its address with `stellar-agent profile show NAME`"
    )]
    ProfileSignerAlreadyPinned,

    /// The network flag must assert the loaded profile's chain.
    #[error(
        "`--network {flag}` does not match profile `{profile}` on `{chain}`. Remove the flag, or select a profile on that chain with `--profile NAME`."
    )]
    NetworkFlagMismatch {
        /// The supplied network flag.
        flag: String,
        /// The selected profile name.
        profile: String,
        /// The loaded profile's chain.
        chain: String,
    },

    /// An overlay names a field whose value belongs to the profile file.
    #[error(
        "profile field `{field}` is read from the profile file only; remove it from the environment, the overlay, or the command line"
    )]
    ProfileNonOverlayableField {
        /// The non-overlayable field named by the overlay.
        field: &'static str,
    },

    /// An overlay sets a tighten-only field to a value other than `true`.
    ///
    /// # Wire code
    ///
    /// `"profile.non_overlayable_field"`, shared with
    /// [`ValidationError::ProfileNonOverlayableField`].
    #[error(
        "profile field `{field}` may only be set to `true` outside the profile file; set it in the profile file, or remove it from the environment and the overlay"
    )]
    ProfileOverlayMayOnlyTighten {
        /// The tighten-only field named by the overlay.
        field: &'static str,
    },

    /// The profile is halted: its halt marker exists and is valid.
    ///
    /// Every action that signs or submits, on the CLI and on the MCP server,
    /// and every MCP tool that is not read-only, refuses with this error until
    /// `stellar-agent profile resume` removes the marker.
    ///
    /// # Wire code
    ///
    /// `"profile.halted"`.
    #[error(
        "profile \"{profile}\" is halted since {halted_at}{}; run \"stellar-agent profile resume --profile {word}\" to lift it",
        reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default(),
        word = shell_word(profile)
    )]
    ProfileHalted {
        /// The halted profile.
        profile: String,
        /// When the halt was set, RFC 3339 UTC.
        halted_at: String,
        /// The operator's reason, when one was given.
        reason: Option<String>,
    },

    /// The profile's halt marker exists and cannot be read as a valid marker.
    ///
    /// Refuses every action a halt refuses: a marker that cannot be read
    /// fails closed. `profile resume` refuses it too: a resume reads the
    /// marker before it records the row and removes the marker.
    ///
    /// # Wire code
    ///
    /// `"profile.halt_unreadable"`.
    #[error(
        "the halt marker of profile \"{profile}\" cannot be read ({detail}); agent actions and \"stellar-agent profile resume --profile {word}\" stay refused until the marker file is repaired or removed",
        word = shell_word(profile)
    )]
    ProfileHaltUnreadable {
        /// The profile whose marker cannot be read.
        profile: String,
        /// The read failure.
        detail: String,
    },

    /// A protected profile was selected without an explicit `--profile` flag.
    #[error(
        "profile `{name}` carries mainnet protections and loads only with `--profile {word}`; {}",
        named_by.selection_description(),
        word = shell_word(name)
    )]
    ProtectedRequiresExplicitProfile {
        /// The selected profile name.
        name: String,
        /// The input that supplied the profile name.
        named_by: crate::profile::ProfileNameSource,
    },

    /// The action does not support protected testnet.
    ///
    /// # Wire code
    ///
    /// `"profile.protected_writes_unavailable"`.
    #[error(
        "profile `{profile}` selects mainnet-equivalent protections on testnet; this action requires standard testnet"
    )]
    ProtectedWritesUnavailable {
        /// The protected testnet profile.
        profile: String,
    },

    /// The selected profile's `policy_owner_key_id.service` names a different
    /// profile than the one that was requested.
    ///
    /// Both binaries derive per-profile state paths (the signed policy file,
    /// the owner-key keyring entry, and on the MCP surface the approval store
    /// and window state) from the loaded profile's own contents. A file
    /// copied or renamed from another profile therefore governs that other
    /// profile's state while every message names the requested one. The
    /// refusal is produced by
    /// [`profile_name_mismatch_refusal`](crate::profile::name::profile_name_mismatch_refusal);
    /// `detail` carries its rendered message, which names the offending
    /// field and states the recovery without repeating either profile name or
    /// the field's stored value.
    ///
    /// # Wire code
    ///
    /// `"profile.name_mismatch"`: a `profile.*` taxonomy code on a
    /// validation-class variant, matching `AuditLogNotFound`'s precedent. It
    /// is deliberately NOT `validation.config_invalid`: that code already
    /// carries "the profile NAME is not a usable path component", and an agent
    /// must be able to tell that apart from "the profile FILE belongs to
    /// another profile". The two have unrelated recovery.
    #[error("{detail}")]
    ProfileNameMismatch {
        /// The rendered refusal: the offending field and the recovery path,
        /// without either profile name or the stored field value.
        detail: String,
    },

    /// A deletion record blocks profile use and recreation until deletion finishes.
    /// The record basename contains a validated profile name, never document text.
    /// Resume with `profile delete <NAME>`; this keeps `profile.deletion_pending`.
    #[error("deletion record {record} blocks this profile; resume with profile delete")]
    ProfileDeletionPending {
        /// Basename of the deletion record.
        record: String,
    },

    /// Repair ownership metadata before retrying.
    /// Wire code: `profile.ownership_undetermined`.
    #[error("profile ownership is undetermined: {detail}")]
    ProfileOwnershipUndetermined {
        /// Fixed diagnostic text without document contents or secret values.
        detail: String,
    },

    /// A protected deletion requires explicit acknowledgment.
    /// Wire code: `profile.delete_requires_protected`.
    #[error("this profile carries mainnet protections; pass --protected to delete it")]
    ProfileDeleteRequiresProtected,

    /// Remove the unused flag for standard testnet.
    /// Wire code: `profile.delete_unused_protected`.
    #[error("--protected is unused for this standard profile")]
    ProfileDeleteUnusedProtected,

    /// Use terminals for typed-name confirmation.
    /// Wire code: `profile.delete_interactive_required`.
    #[error("profile delete requires a terminal on stdin and stderr")]
    ProfileDeleteInteractiveRequired,

    /// Confirmation was declined, interrupted, or unreadable.
    /// Wire code: `profile.delete_canceled`.
    #[error("profile deletion was not confirmed; nothing changed")]
    ProfileDeleteCanceled,

    /// Inspect the changed document before retrying.
    /// Wire code: `profile.delete_changed`.
    #[error("the profile document changed; deletion refuses without removing it")]
    ProfileDeleteChanged,

    /// Recover the record before resuming deletion.
    /// Wire code: `profile.delete_record_invalid`.
    #[error("deletion record is invalid: {detail}")]
    ProfileDeleteRecordInvalid {
        /// Fixed diagnostic text without document contents or secret values.
        detail: String,
    },

    /// Restore the recorded backend and scope.
    /// Wire code: `profile.delete_backend_mismatch`.
    #[error("resume requires the recorded keyring backend and storage scope")]
    ProfileDeleteBackendMismatch,

    /// Stop the process using the profile before retrying.
    /// Wire code: `profile.delete_locked`.
    #[error("a profile lock is held; stop its user before deleting")]
    ProfileDeleteLocked,

    /// An access failure before recording deletion leaves no resume record.
    /// Wire code: `profile.delete_io`.
    #[error("profile deletion could not access a file; correct access and retry profile delete")]
    ProfileDeleteIo,

    /// An access failure after recording deletion keeps the resume record.
    /// Wire code: `profile.delete_io`.
    #[error(
        "profile deletion could not access a recorded file; correct access and resume with profile delete"
    )]
    ProfileDeleteRecordedIo,

    /// A resource survived verification; retain the deletion record.
    /// Wire code: `profile.delete_incomplete`.
    #[error(
        "recorded resources remain; stop writers and review shared references before resuming with profile delete"
    )]
    ProfileDeleteIncomplete,

    /// The profile's keyring references conflict with its host-local scope.
    #[error("{detail}")]
    ProfileKeyScopeConflict {
        /// Resolved profile name, or empty when the requested name has no file.
        profile: String,
        /// Snake-case finding kind.
        kind: &'static str,
        /// Bounded, path-redacted finding text.
        detail: String,
    },

    /// Committed queued operator rows are missing, changed, or reordered.
    #[error("{detail}")]
    AuditOutboxRowsMissing {
        /// Diagnostic led by the outbox-loss code and its recovery command.
        detail: String,
    },

    /// The audit outbox holds its cap of queued rows. Nothing is queued.
    #[error("{detail}")]
    AuditOutboxFull {
        /// Diagnostic led by the outbox-capacity code.
        detail: String,
    },

    /// A queued row would exceed the audit log's row cap. Nothing is queued.
    #[error("{detail}")]
    AuditOutboxRowTooLarge {
        /// Diagnostic led by the row-size code.
        detail: String,
    },

    /// The consent evidence files do not match the trusted owner state.
    #[error("{detail}")]
    AuditOutboxEvidenceUnusable {
        /// Diagnostic led by the evidence code; it names only a static reason.
        detail: String,
    },

    /// An outbox-loss acknowledgement finds no committed loss.
    #[error("{detail}")]
    AuditOutboxLossNotFound {
        /// Diagnostic describing the refused acknowledgement.
        detail: String,
    },

    /// A held audit carrier lock file is not the recorded file, or the outbox
    /// moved to a new generation while a holder waited.
    ///
    /// # Wire code
    ///
    /// `"audit.carrier_replaced"`.
    #[error("{detail}")]
    AuditCarrierReplaced {
        /// Diagnostic led by `audit.carrier_replaced`.
        detail: String,
    },

    /// A keyed audit log has no recorded carrier identities.
    ///
    /// # Wire code
    ///
    /// `"audit.carriers_unbound"`.
    #[error("{detail}")]
    AuditCarriersUnbound {
        /// Diagnostic led by `audit.carriers_unbound`.
        detail: String,
    },

    /// The platform cannot identify a held audit carrier lock file.
    ///
    /// # Wire code
    ///
    /// `"audit.carrier_identity_unavailable"`.
    #[error("{detail}")]
    AuditCarrierIdentityUnavailable {
        /// Diagnostic led by `audit.carrier_identity_unavailable`.
        detail: String,
    },

    /// Another process holds an audit carrier lock file required for recovery.
    ///
    /// # Wire code
    ///
    /// `"audit.carriers_busy"`.
    #[error("{detail}")]
    AuditCarriersBusy {
        /// Diagnostic led by `audit.carriers_busy`.
        detail: String,
    },

    /// A staged outbox generation remains from an unfinished carrier binding.
    ///
    /// # Wire code
    ///
    /// `"audit.carrier_binding_incomplete"`.
    #[error("{detail}")]
    AuditCarrierBindingIncomplete {
        /// Diagnostic led by `audit.carrier_binding_incomplete`.
        detail: String,
    },

    /// A verb that writes audit rows refused because the profile's audit
    /// chain-root HMAC key could not be loaded from the platform keyring.
    ///
    /// `stellar-agent profile init` creates this key. It is missing when that
    /// step failed, when the entry was removed, or when the profile file was
    /// written by other means; `stellar-agent profile rotate-audit-key` then
    /// mints one. That mint applies only to a log without entry tags: a log
    /// under entry tags takes rows only under its own key, so the message sends
    /// a missing key on such a log to restoring it. A stored key that cannot be
    /// read or decoded is refused by `rotate-audit-key` too. This is the
    /// fail-closed pre-flight: the verb proves the audit writer is acquirable BEFORE any
    /// signing key is touched or transaction submitted, refusing here instead
    /// of proceeding unaudited.
    ///
    /// Distinct from [`ValidationError::AuditLogNotFound`]: that variant is
    /// `stellar-agent audit verify` finding no log file to verify (a read-path
    /// concern); this variant is an audited verb finding the audit chain-root
    /// key itself unavailable (a write-path pre-flight). Distinct from
    /// [`ValidationError::AuditWriterOpenFailed`]: that variant covers a key
    /// that loaded successfully but whose writer could not be opened (e.g. a
    /// registry path/key mismatch); a different remedy applies.
    ///
    /// # Wire code
    ///
    /// `"audit.chain_key_unavailable"`.
    #[error(
        "profile '{profile}' has no usable audit chain-root key; the command refuses to proceed \
         unaudited. A profile whose audit log carries no entry tags mints one with \
         `stellar-agent profile rotate-audit-key {word}`. A log under entry tags takes \
         rows only under its own key: restore that key to its keyring entry, or see \
         docs/maintainers/audit-log-recovery.md section 10. A stored key that cannot be read or \
         decoded is refused by the rotation too",
        word = shell_word(profile)
    )]
    AuditChainKeyUnavailable {
        /// The profile name whose audit chain-root key is unavailable.
        profile: String,
    },

    /// A verb that writes audit rows refused because the profile's audit writer
    /// could not be opened, even though its audit chain-root HMAC key loaded
    /// successfully.
    ///
    /// `AuditWriterRegistry` is a process-lifetime cache keyed by profile
    /// name: the first successful open for a given profile name pins its
    /// `(log_path, hmac_key)` pair for the remainder of the process, so a
    /// later open presenting a different path or key for the SAME profile
    /// name fails here. Unlike [`ValidationError::AuditChainKeyUnavailable`],
    /// running `stellar-agent profile rotate-audit-key` does not fix this; a
    /// path or key mismatch requires resolving the conflicting registration
    /// (or restarting the process), not minting a new key. Shares the same
    /// fail-closed pre-flight discipline: the verb refuses here instead of
    /// proceeding unaudited.
    ///
    /// # Wire code
    ///
    /// `"audit.chain_key_unavailable"` (same wire code as
    /// [`ValidationError::AuditChainKeyUnavailable`]; the two variants carry
    /// distinct operator-facing remedies via their `Display` text; the wire
    /// code intentionally stays unified since both signal "the action is
    /// unauditable, refusing").
    #[error(
        "profile '{profile}' has an audit chain-root key but its audit writer could not be \
         opened; the command refuses to proceed unaudited. Rotating the audit key does not \
         fix this; check for a conflicting audit-log path or key registration for this \
         profile name"
    )]
    AuditWriterOpenFailed {
        /// The profile name whose audit writer could not be opened.
        profile: String,
    },

    /// A verb that writes audit rows refused because the profile's audit log no
    /// longer contains the chain tip its keyring-held anchor names.
    ///
    /// The hash chain links each entry to its predecessor and the per-file
    /// chain-root signature covers each file's first entry. Both verify a
    /// PREFIX, so restoring an older copy of the active log, or truncating it,
    /// leaves a log that still verifies. The anchor keeps the tip's entry count,
    /// hash, and byte offset in the keyring, outside the log file, and this
    /// refusal is what a rolled-back, truncated, or substituted log produces.
    /// Anyone who can restore the keyring's own storage together with the log
    /// can restore an older state. With a headless keyring backend the anchor
    /// is kept in a file on the same host, and anyone who can write that file
    /// can restore an older anchor or delete one.
    ///
    /// A log that moved FORWARD past the anchor is not this: unkeyed writers
    /// append without moving the anchor, and the next keyed acquisition absorbs
    /// the gap and re-anchors.
    ///
    /// Recovery requires establishing why the file changed, then
    /// `stellar-agent audit reanchor --profile <name> --acknowledge-rollback`.
    /// Rotating the audit key does not fix it.
    ///
    /// # Wire code
    ///
    /// `"audit.tip_anchor_mismatch"`.
    #[error(
        "profile '{profile}' has an audit log whose chain tip is not the one its anchor \
         names ({reason}); the command refuses to proceed against a log that may have been \
         rolled back or truncated. Investigate, then run \
         `stellar-agent audit reanchor --profile {word} --acknowledge-rollback` to accept \
         the current tip",
        word = shell_word(profile)
    )]
    AuditTipAnchorMismatch {
        /// The profile name whose audit log failed the tip-anchor check.
        profile: String,
        /// Which half of the check the log failed, in the writer's own words.
        ///
        /// A log that was overwritten in place and a log that was replaced by a
        /// rename need different things looked at, and the operator only ever
        /// sees the envelope. The wire code stays the same for both.
        reason: String,
    },

    /// A verb that writes audit rows refused because no tip anchor is stored
    /// for the profile's audit log while the log shows one was.
    ///
    /// The evidence is a fact that outlives the anchor: an audit binding
    /// recorded before this use, a chain-root sidecar on the active log file,
    /// or an `audit_tip_anchored` row in it. Deleting the anchor and truncating
    /// the log would otherwise be adopted as a fresh log, and the removed rows
    /// would leave no trace. A log written only by unkeyed writers carries none
    /// of these facts and is adopted on its first keyed use.
    ///
    /// Recovery requires establishing why the anchor is gone, then
    /// `stellar-agent audit reanchor --profile <name> --acknowledge-rollback`.
    ///
    /// # Wire code
    ///
    /// `"audit.tip_anchor_missing"`.
    #[error(
        "profile '{profile}' has an audit log with no tip anchor stored for it, although \
         {evidence}; the command refuses to proceed against a log whose anchor was removed. \
         Investigate, then run \
         `stellar-agent audit reanchor --profile {word} --acknowledge-rollback` to accept \
         the current tip",
        word = shell_word(profile)
    )]
    AuditTipAnchorMissing {
        /// The profile name whose audit log has no anchor.
        profile: String,
        /// What shows the log was anchored before, in the writer's own words.
        evidence: String,
    },

    /// A verb that writes audit rows refused because the profile's audit log
    /// could not be used, for a reason that is about the LOG rather than about
    /// the chain-root key or its registration.
    ///
    /// A held writer lock, an archive that cannot supply the cross-file chain
    /// seed, a log whose own linkage is broken, an unreadable tip anchor. None
    /// of these is fixed by minting or rotating a key, and none of them is a
    /// path or key registration conflict, so neither
    /// [`ValidationError::AuditChainKeyUnavailable`]'s remedy nor
    /// [`ValidationError::AuditWriterOpenFailed`]'s applies.
    ///
    /// `detail` leads with the `audit.*` sub-code for the specific condition.
    /// The sub-code identifies the troubleshooting row and recovery runbook section.
    ///
    /// # Wire code
    ///
    /// `"audit.chain_key_unavailable"`, shared with the two variants above
    /// because all three mean the same thing to a caller deciding whether to
    /// proceed: the action is unauditable, so it is refused. The remedy is what
    /// differs, and that is in the message.
    #[error(
        "profile '{profile}' cannot be audited: {detail}; the command refuses to proceed \
         unaudited. See docs/maintainers/audit-log-recovery.md"
    )]
    AuditLogUnusable {
        /// The profile whose audit log could not be used.
        profile: String,
        /// The condition, leading with its `audit.*` sub-code.
        detail: String,
    },

    /// `audit reanchor` was run without `--acknowledge-rollback`.
    ///
    /// Moving the anchor forgives whatever made the log disagree with it, which
    /// may have been a restore from backup or may have been tampering. The verb
    /// therefore reports what it would do and refuses until the operator says
    /// explicitly that the current tip is the one to trust.
    ///
    /// Both anchors are reported as `<entry count>:<end offset>` coordinates;
    /// `current` is `none` when the log has never been anchored. When the log
    /// ends in an unfinished row, the acknowledged run refuses it, so the
    /// message names that row and how to remove it instead of the flag.
    ///
    /// # Wire code
    ///
    /// `"validation.acknowledgement_required"`.
    #[error(
        "profile '{profile}' audit log would be re-anchored from {current} to {proposed} \
         (entries:bytes); {next_step}",
        next_step = reanchor_next_step(profile, *unfinished_row)
    )]
    AuditReanchorNotAcknowledged {
        /// The profile whose audit log would be re-anchored.
        profile: String,
        /// Coordinates of the anchor in force, or `none`.
        current: String,
        /// Coordinates the anchor would move to.
        proposed: String,
        /// Byte offset at which an unfinished last row of the log starts, or
        /// `None` when the log ends on a complete line.
        unfinished_row: Option<u64>,
    },

    /// `audit reanchor` found entries past the last entry with a valid entry
    /// tag and was run without `--acknowledge-unauthenticated-tail`.
    ///
    /// Once a log's entry tags are in force, an entry without a valid tag was
    /// not written by a writer holding the profile's audit key. The repair
    /// keeps such entries and covers them with an `audit_entries_quarantined`
    /// row only when the operator says so; nothing is written otherwise.
    ///
    /// # Wire code
    ///
    /// `"validation.acknowledgement_required"`.
    #[error(
        "profile '{profile}' audit log ends in {count} entries without a valid entry tag; nothing was written. Re-run `stellar-agent audit reanchor --profile {word}` with --acknowledge-unauthenticated-tail to keep them as quarantined entries once you have established where they came from",
        word = shell_word(profile)
    )]
    AuditUnauthenticatedTailNotAcknowledged {
        /// The profile whose audit log ends in unauthenticated entries.
        profile: String,
        /// The number of entries past the last authenticated entry.
        count: u64,
    },

    /// A keyed audit writer refused because the profile's audit binding in the
    /// keyring names another log path or audit key, or cannot be parsed.
    ///
    /// The binding records the log path digest and the audit-key coordinate a
    /// persisted profile last wrote under. A profile file edited to name
    /// another log or key has an anchor coordinate with nothing stored at it,
    /// so the writer refuses until the operator acknowledges the change with
    /// `stellar-agent audit reanchor --acknowledge-binding-change`. The message
    /// names the profile and the remedy, never a path, a coordinate, or the
    /// stored record.
    ///
    /// # Wire code
    ///
    /// `"audit.log_binding_changed"`.
    #[error(
        "profile '{profile}' names an audit log or audit key other than the one recorded for it in the keyring; audit writes refuse until the change is acknowledged. Confirm the change, then run `stellar-agent audit reanchor --profile {word} --acknowledge-binding-change`",
        word = shell_word(profile)
    )]
    AuditLogBindingChanged {
        /// The profile whose audit binding changed.
        profile: String,
    },

    /// `audit reanchor` found a changed audit binding and an acknowledgement
    /// flag the change requires is missing.
    ///
    /// Nothing is written. `missing` names the flag or flags to add.
    ///
    /// # Wire code
    ///
    /// `"validation.acknowledgement_required"`.
    #[error(
        "profile '{profile}' has a changed audit binding and the repair requires {missing}; nothing was written. Re-run `stellar-agent audit reanchor --profile {word}` with {missing} once you have confirmed the change",
        word = shell_word(profile)
    )]
    AuditBindingChangeNotAcknowledged {
        /// The profile whose audit binding changed.
        profile: String,
        /// The missing acknowledgement flag or flags.
        missing: &'static str,
    },

    /// A key that is not an owner key is, or would sit at the place of, an owner
    /// public key.
    ///
    /// The refusal covers every such key of the wallet: the symmetric keys, the
    /// signer, the pool master key and the provider credentials. A coordinate in
    /// the owner key namespace refuses before any keyring access. A loaded
    /// symmetric key also refuses when it equals the profile's own owner public
    /// key. The message names the field of the key, never key material.
    ///
    /// # Wire code
    ///
    /// `"validation.key_matches_owner_public_key"`.
    #[error(
        "the key for `{field}` is an owner public key or sits in the owner key namespace. Point `{field}` at its own keyring entry"
    )]
    KeyMatchesOwnerPublicKey {
        /// The profile field whose key was refused.
        field: &'static str,
    },

    /// A keyring reference of the wallet names the reserved installation service.
    ///
    /// # Wire code
    ///
    /// `"validation.installation_key_coordinate"`.
    #[error(
        "`{field}` names the reserved service `stellar-agent-toolsets`. Point `{field}` at its own profile keyring coordinate"
    )]
    InstallationKeyCoordinate {
        /// The profile field whose coordinate is refused.
        field: &'static str,
    },

    /// A keyring reference of the wallet names a policy pin.
    ///
    /// # Wire code
    ///
    /// `"validation.policy_pin_coordinate"`.
    #[error(
        "`{field}` names a policy pin; a policy pin changes only through a verified policy load"
    )]
    PolicyPinCoordinate {
        /// The field whose coordinate is refused.
        field: &'static str,
    },

    /// The secret environment variable named by the argument is not set.
    ///
    /// Wire code: `validation.secret_env_not_set`.
    #[error("the secret environment variable named by the argument is not set")]
    SecretEnvNotSet,

    /// The secret environment variable holds a value that is not an S-strkey.
    ///
    /// Wire code: `validation.secret_env_invalid`.
    #[error("the secret environment variable named by the argument must contain a valid S-strkey")]
    SecretEnvInvalid,

    /// A value-moving signing verb was invoked without any signer-source flag.
    ///
    /// These verbs require the operator to name where the signing key comes
    /// from (an environment variable holding an `S...` strkey, or a connected
    /// Ledger device). When no such flag is supplied the verb refuses before
    /// any key access or network call.
    ///
    /// `detail` carries the verb's own actionable flag guidance naming the
    /// flags it accepts. It is operator-facing text with no secret material.
    ///
    /// # Wire code
    ///
    /// `"validation.signer_source_required"`.
    #[error("{detail}")]
    SignerSourceRequired {
        /// Operator-facing guidance naming the signer-source flags this verb
        /// accepts. Non-secret text.
        detail: String,
    },

    /// A runtime signing verb for a protected profile was given an
    /// environment-variable seed source without a hardware override.
    ///
    /// Runtime signing on a profile with mainnet protections never reads a seed
    /// from the process environment: an exported seed stays readable in the
    /// environment of the process and of every child process for its whole life.
    /// The verb refuses before identity preflight, the write context, any keyring
    /// read, or any request. The message names no variable or verb-specific flag.
    ///
    /// # Wire code
    ///
    /// `"validation.protected_secret_env_refused"`.
    #[error(
        "runtime signing for a profile with mainnet protections does not read a seed from the environment"
    )]
    ProtectedSecretEnvRefused,

    /// A protected profile lacks the required per-operation classic fee cap.
    ///
    /// Protected classic preparation checks `classic_max_fee_per_op_stroops`,
    /// and signed protected classic writes require a signed policy fee cap.
    ///
    /// # Wire code
    ///
    /// `"validation.classic_fee_cap_required"`.
    #[error(
        "the protected profile lacks a required classic per-operation fee cap; set \
         classic_max_fee_per_op_stroops in the profile file and in the signed policy"
    )]
    ClassicFeeCapRequired,

    /// A classic per-operation fee exceeds the cap that applies to it.
    ///
    /// The text names where the fee came from and which cap decided, because
    /// the remedy depends on both: a lower fee from that source, or a higher
    /// cap at the place that sets it.
    ///
    /// # Wire code
    ///
    /// `"fees.percentile_exceeds_cap"`.
    #[error("{}", fee_above_cap_text(*per_op, *cap, *bound, fee_source))]
    FeeAboveCap {
        /// Per-operation fee in stroops that the stage refuses to sign or
        /// send, when the wallet derived it.
        per_op: DerivedFee,
        /// The per-operation cap that decided, in stroops.
        cap: u32,
        /// Where that cap comes from.
        bound: FeeBound,
        /// Where the per-operation fee came from.
        fee_source: FeeSource,
    },

    /// A per-operation fee multiplied by the operation count does not fit
    /// the transaction's `u32` fee field.
    ///
    /// # Wire code
    ///
    /// `"validation.fee_total_overflow"`.
    #[error(
        "classic_fee_per_op_stroops multiplied by the operation count must fit in u32; \
         lower classic_fee_per_op_stroops."
    )]
    FeeTotalOverflow {
        /// Operations in the transaction.
        op_count: u32,
    },

    /// A classic transaction holds more operations than the protocol allows.
    ///
    /// # Wire code
    ///
    /// `"validation.operation_count_exceeded"`.
    #[error(
        "a transaction holds at most {max_ops} operations and this one has {op_count}; \
         split it into several transactions."
    )]
    OperationCountExceeded {
        /// Operations in the transaction.
        op_count: usize,
        /// The most operations a transaction can hold.
        max_ops: u32,
    },

    /// The persisted policy window-state of a protected profile cannot be
    /// verified, so neither its spend history nor its authorizations are
    /// known.
    ///
    /// No verb recovers such state; create a profile under a new name.
    ///
    /// # Wire code
    ///
    /// `"policy.window_state_unverifiable"`.
    #[error(
        "policy.window_state_unverifiable: the policy window-state of protected profile \
         '{profile}' cannot be verified ({defect}). No verb recovers such state; create a profile under a new name."
    )]
    WindowStateUnverifiable {
        /// Selected profile name.
        profile: String,
        /// Stable label of the defect found.
        defect: &'static str,
    },

    /// The selected network disagrees with authenticated spending state.
    #[error(
        "the profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name."
    )]
    WindowChainMismatch,

    /// Retained spending state lacks authenticated network provenance.
    #[error(
        "spending state has no complete authenticated network provenance. No verb recovers such state; create a profile under a new name."
    )]
    WindowChainUnverifiable,

    /// The window reset requires the policy owner's signature.
    #[error(
        "profile '{profile}' reset-window-state requires the policy owner's signature through --owner-secret-env; the reset changes no window state"
    )]
    ResetWindowStateOwnerRequired {
        /// Selected profile name.
        profile: String,
    },

    /// The supplied seed does not derive to the pinned policy owner.
    #[error(
        "profile '{profile}' reset-window-state owner {derived} does not match pinned owner {pinned}; the reset changes no window state"
    )]
    ResetWindowStateOwnerMismatch {
        /// Selected profile name.
        profile: String,
        /// The public key derived from the supplied seed.
        derived: String,
        /// The public key named by the verified policy pin.
        pinned: String,
    },

    /// The owner's signature does not verify over the reset statement.
    #[error(
        "profile '{profile}' reset-window-state owner signature does not verify over this reset; the reset changes no window state"
    )]
    ResetWindowStateSignatureInvalid {
        /// Selected profile name.
        profile: String,
    },

    /// The window-state reset refused because an authorization is still open.
    ///
    /// # Wire code
    ///
    /// `"profile.reset_window_state_open_authorizations"`.
    #[error(
        "profile '{profile}' holds {open} open authorization(s); reset-window-state \
         refuses until each is used or expires"
    )]
    ResetWindowStateOpenAuthorizations {
        /// Selected profile name.
        profile: String,
        /// Number of effective open authorizations.
        open: usize,
    },

    /// The window-state reset refused because the store's authenticated
    /// format version is newer than any this build reads.
    ///
    /// A newer build wrote the file, and its contents cannot be judged here,
    /// so the reset changes nothing; the build that wrote it reads the file.
    ///
    /// # Wire code
    ///
    /// `"profile.reset_window_state_newer_version"`.
    #[error(
        "the policy window-state of profile '{profile}' cannot be reset: policy window-state \
         version must be supported by this build; use the build that wrote the file"
    )]
    ResetWindowStateNewerVersion {
        /// Selected profile name.
        profile: String,
    },

    /// The starting balance of a new account is below two base reserves, the
    /// least an account holds without a reserve sponsor.
    ///
    /// # Wire code
    ///
    /// `"validation.starting_balance_below_reserve"`.
    #[error("the starting balance of a new account must be at least {minimum}, two base reserves")]
    StartingBalanceBelowReserve {
        /// Two base reserves.
        minimum: crate::StellarAmount,
    },

    /// A protected value call names no business id.
    ///
    /// # Wire code
    ///
    /// `"validation.business_id_required"`.
    #[error(
        "business_id is required: name the operation with 1 to 64 printable ASCII bytes, \
         without spaces"
    )]
    BusinessIdRequired,

    /// The business id is longer than 64 bytes or holds a byte outside
    /// printable ASCII without the space.
    ///
    /// # Wire code
    ///
    /// `"validation.business_id_invalid"`.
    #[error(
        "business_id must hold 1 to 64 printable ASCII bytes, without spaces; choose another id"
    )]
    BusinessIdInvalid,

    /// The business id names a retained operation with another intent, or the
    /// operation's envelope differs from the one it recorded.
    ///
    /// # Wire code
    ///
    /// `"operation.business_id_conflict"`.
    #[error(
        "business_id names a retained operation with another intent; choose another business_id"
    )]
    OperationBusinessIdConflict,

    /// A closed operation whose retained digest cannot establish a match.
    /// MCP gives payment status guidance. Other surfaces keep the
    /// existing conflict rendering.
    #[error("{}", ValidationError::OperationBusinessIdConflict)]
    CompactedOperationConflict,

    /// A commit repeats a business id other than the one its preparation
    /// opened.
    ///
    /// # Wire code
    ///
    /// `"operation.business_id_mismatch"`.
    #[error(
        "business_id differs from the one the preparation returned; repeat the prepared business_id"
    )]
    OperationBusinessIdMismatch,

    /// A status call names neither a transaction hash nor a business id, or
    /// names two that identify different operations.
    ///
    /// # Wire code
    ///
    /// `"validation.usage_error"`.
    #[error("{detail}")]
    StatusSelectors {
        /// Which selector rule the call broke.
        detail: &'static str,
    },

    /// A status call names a business id that no retained operation
    /// or tombstone carries.
    ///
    /// # Wire code
    ///
    /// `"operation.unknown"`.
    #[error("no retained operation has this business_id")]
    OperationUnknown,

    /// The window-state reset refused because an operation has not reached a
    /// terminal state.
    ///
    /// # Wire code
    ///
    /// `"reset.operations_open"`.
    #[error(
        "the spending window holds {open} open operation(s); the reset refuses until each ends"
    )]
    ResetOperationsOpen {
        /// Number of operations outside a terminal state.
        open: usize,
    },

    /// Total-budget accounting cannot read the policy pin. The window may be
    /// empty.
    ///
    /// # Wire code
    ///
    /// `"policy.total_epoch_unavailable"`.
    #[error("total-budget accounting requires a readable policy pin ({detail})")]
    TotalEpochUnavailable {
        /// Why the pin cannot be read.
        detail: String,
    },

    /// A total-budget debit names a policy other than the pinned one.
    ///
    /// # Wire code
    ///
    /// `"policy.total_epoch_stale"`.
    #[error("the total-budget debit was sized under a policy other than the pinned one")]
    TotalEpochStale,

    /// The policy pinned when an earlier build's spending window was loaded
    /// admits no further total-budget debit.
    ///
    /// # Wire code
    ///
    /// `"policy.total_epoch_retired"`.
    #[error(
        "the spending window cannot account for total-budget debits recorded by an earlier \
         build; sign and install a new policy"
    )]
    TotalEpochRetired,

    /// The unlisted-recipient allowance is spent, and the authorization runs
    /// under policy authority. A per-payment approval covers the payment.
    ///
    /// # Wire code
    ///
    /// `"policy.approval_required"`.
    #[error("the unlisted-recipient allowance is spent; this payment needs a per-payment approval")]
    UnlistedApprovalRequired,

    /// A spending sum exceeds its representation, so nothing was recorded.
    ///
    /// # Wire code
    ///
    /// `"policy.accounting_overflow"`.
    #[error("the spending sum overflows; nothing was recorded")]
    AccountingOverflow,

    /// An accounting contributor or native fee is invalid.
    ///
    /// # Wire code
    ///
    /// `"policy.accounting_invalid"`.
    #[error("a policy accounting amount or fee is invalid")]
    AccountingInvalid,

    /// The reset refuses while approvals remain inside their waiting windows.
    ///
    /// # Wire code
    ///
    /// `"reset.approvals_pending"`.
    #[error("the spending window holds {pending} pending approval(s)")]
    ResetApprovalsPending {
        /// Number of pending approvals inside their waiting windows.
        pending: usize,
    },

    /// The audit row of an operation step could not be appended, so the step
    /// was not committed.
    ///
    /// # Wire code
    ///
    /// `"audit.append_failed"`.
    #[error(
        "the audit row of the operation step could not be appended ({detail}); nothing was recorded"
    )]
    AuditAppendFailed {
        /// Non-secret writer failure detail.
        detail: String,
    },
}

/// What keeps a protected profile's oracle from being usable.
///
/// Carried by [`ValidationError::ProtectedOracleRequired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectedOracleGap {
    /// The profile sets no `oracle_provider_url`.
    UrlMissing,
    /// The profile sets `oracle_provider_url` but holds no
    /// `providers.oracle` record.
    RecordMissing,
}

impl ProtectedOracleGap {
    /// The refusal text: what is missing and how to supply it.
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

/// Where a classic per-operation fee came from.
///
/// Carried by [`ValidationError::FeeAboveCap`] so its text names the remedy
/// that fits the source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeSource {
    /// Selected from the fee statistics at a percentile.
    Selected {
        /// Percentile label, such as `p95`.
        percentile: String,
    },
    /// Given explicitly by the caller through the CLI `--fee` flag.
    Explicit,
    /// Given explicitly by the caller through a named surface argument
    /// (for example `fee` over MCP).
    ExplicitArgument {
        /// Surface argument name (for example `"fee"`).
        argument: &'static str,
    },
    /// The profile's `classic_fee_per_op_stroops`.
    ProfileDefault,
    /// The built-in default when no profile fee applies.
    CommandDefault,
    /// Decoded from a presented or staged envelope.
    Envelope,
}

/// Where the per-operation cap that a fee exceeds comes from.
///
/// Carried by [`ValidationError::FeeAboveCap`] so its text names the cap that
/// decided and the way to raise it.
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
    /// Names the cap with its amount.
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

    /// Names the cap beside a fee that the caller or the profile chose. The
    /// profile cap appears as its field.
    fn cap_name_beside_chosen_fee(self, cap: u32) -> String {
        match self {
            Self::Profile => "classic_max_fee_per_op_stroops".to_owned(),
            _ => self.cap_name(cap),
        }
    }

    /// How to raise the cap.
    const fn remedy(self) -> &'static str {
        match self {
            Self::Profile => "raise classic_max_fee_per_op_stroops",
            Self::SignedPolicy => {
                "have the owner sign a policy with a higher classic_max_fee_per_op_stroops"
            }
            Self::Both => {
                "raise classic_max_fee_per_op_stroops in the profile file and in a newly signed \
                 policy"
            }
            Self::ApprovedRequest => "prepare the request again and approve it",
        }
    }
}

/// The per-operation fee a cap refusal reports.
///
/// A fee the caller or the profile chose is the refused value, so the wallet
/// keeps no copy of it; a fee the wallet derived stays for the diagnostic.
/// It is a `u64` because the fee of a presented envelope can exceed a `u32`.
/// [`DerivedFee::new`] is the only constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedFee(Option<u64>);

impl DerivedFee {
    /// Keeps `per_op` unless `fee_source` names a fee the caller or the
    /// profile chose.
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

    /// The derived fee in stroops, or `None` for a chosen fee.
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
/// with its anchor, and then needs no re-anchor. The error does not carry the
/// path of the log, so `LOG_PATH` stands for it, as in `audit verify --help`.
fn reanchor_next_step(profile: &str, unfinished_row: Option<u64>) -> String {
    match unfinished_row {
        None => "this accepts the current log as authoritative and cannot be undone — \
                 re-run with --acknowledge-rollback once you have established why the log changed"
            .to_owned(),
        Some(offset) => format!(
            "the last row, which starts at byte {offset}, is not complete, and \
             --acknowledge-rollback refuses such a log — stop the processes that use this log and \
             run this command again, because a running one can still be writing the row. If the \
             row is still reported, cut the file at the byte that run names, as \
             docs/maintainers/audit-log-recovery.md section 2.3 describes, then run \
             `stellar-agent audit verify --profile {} LOG_PATH`, where LOG_PATH is the \
             `audit_log_path` of the profile; --acknowledge-rollback is needed only if that \
             refuses the log",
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

/// The report code for a queued consent row, not an error.
pub const AUDIT_OUTBOX_QUEUED: &str = "audit.outbox_queued";

/// The reason [`ValidationError::ProfileBusy`] gives before it names the command
/// to run. `pool init` names another command after it.
pub const PROFILE_BUSY_REASON: &str = "another command is changing this profile";

/// Wire code of [`ValidationError::ProfileSignerAlreadyPinned`].
pub const PROFILE_SIGNER_ALREADY_PINNED: &str = "profile.signer_already_pinned";

impl ValidationError {
    /// An [`Self::AddressInvalid`] that names an argument or field which must
    /// hold a `G...` or `M...` account address. See [`AddressField::argument`].
    #[must_use]
    pub fn address_argument(name: impl Into<Cow<'static, str>>) -> Self {
        Self::AddressInvalid {
            field: AddressField::argument(name),
        }
    }

    /// An [`Self::AddressInvalid`] whose fixed sentence names the argument or
    /// the check and the form it expects. See [`AddressField::check`].
    #[must_use]
    pub fn address_check(sentence: impl Into<Cow<'static, str>>) -> Self {
        Self::AddressInvalid {
            field: AddressField::check(sentence),
        }
    }

    /// Returns the stable `<namespace>.<subcode>` wire code for this
    /// validation error.
    ///
    /// The wire code uses the namespace of the refusing subsystem, and
    /// [`WalletError::category`] stays [`ErrorCategory::Validation`].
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
            // Audit taxonomy code on a validation-class variant: the code names
            // the subsystem (audit.*) while the category stays Validation.
            Self::AuditLogNotFound { .. } => "audit.log_not_found",
            Self::MainnetRpcUrlRequired { .. } => "validation.mainnet_rpc_url_required",
            Self::ProviderAttestationInvalid { .. } => "validation.provider_attestation_invalid",
            Self::ProfileAlreadyExists { .. } => "validation.profile_already_exists",
            Self::ProfileStateNameTaken { .. } => "validation.profile_state_name_taken",
            Self::ProfileBusy => "profile.busy",
            Self::ProfileSignerAlreadyPinned => PROFILE_SIGNER_ALREADY_PINNED,
            // Profile taxonomy code on a validation-class variant: the code
            // names the subsystem (profile.*) while the category stays
            // Validation, as `AuditLogNotFound` does for audit.*.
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
            // Audit taxonomy code on a validation-class variant: see
            // `AuditLogNotFound` above for the same rationale.
            Self::AuditChainKeyUnavailable { .. } => "audit.chain_key_unavailable",
            // Same wire code as `AuditChainKeyUnavailable` by design; see
            // that variant's doc comment for why the `Display` text differs
            // while the code stays unified.
            Self::AuditWriterOpenFailed { .. } => "audit.chain_key_unavailable",
            // Audit taxonomy code on a validation-class variant: see
            // `AuditLogNotFound` above for the same rationale.
            Self::AuditTipAnchorMismatch { .. } => "audit.tip_anchor_mismatch",
            // Audit taxonomy code on a validation-class variant: see
            // `AuditLogNotFound` above for the same rationale.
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
            // Same wire code as `AuditChainKeyUnavailable` and
            // `AuditWriterOpenFailed` by design; see this variant's doc comment
            // for why the code stays unified while the remedy in the message
            // differs.
            Self::AuditLogUnusable { .. } => "audit.chain_key_unavailable",
            Self::AuditReanchorNotAcknowledged { .. }
            | Self::AuditUnauthenticatedTailNotAcknowledged { .. }
            | Self::AuditBindingChangeNotAcknowledged { .. } => {
                "validation.acknowledgement_required"
            }
            // Audit taxonomy code on a validation-class variant: see
            // `AuditLogNotFound` above for the same rationale.
            Self::AuditLogBindingChanged { .. } => "audit.log_binding_changed",
            Self::InstallationKeyCoordinate { .. } => "validation.installation_key_coordinate",
            Self::PolicyPinCoordinate { .. } => "validation.policy_pin_coordinate",
            Self::KeyMatchesOwnerPublicKey { .. } => "validation.key_matches_owner_public_key",
            Self::SecretEnvNotSet { .. } => "validation.secret_env_not_set",
            Self::SecretEnvInvalid { .. } => "validation.secret_env_invalid",
            Self::SignerSourceRequired { .. } => "validation.signer_source_required",
            Self::ProtectedSecretEnvRefused => "validation.protected_secret_env_refused",
            Self::ProtectionsEnablementInvalid { .. } => "profile.protections_enablement_invalid",
            // Profile taxonomy code on a validation-class variant: see
            // `ProfileNameMismatch` above for the same rationale.
            Self::ProtectedOracleRequired { .. } => "profile.protected_oracle_required",
            Self::ClassicFeeCapRequired => "validation.classic_fee_cap_required",
            // Fee taxonomy code on a validation-class variant: the code names
            // the subsystem (fees.*) while the category stays Validation.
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
            // Operation and reset taxonomy codes on validation-class variants:
            // each names the store section that refuses the caller's request.
            Self::OperationBusinessIdConflict | Self::CompactedOperationConflict => {
                "operation.business_id_conflict"
            }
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

// ──────────────────────────────────────────────────────────────────────────────
// Network errors
// ──────────────────────────────────────────────────────────────────────────────

/// Public identifiers known at the first signed request or a subsequent send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedRequest {
    /// Last ledger at which the authorization can be used.
    pub ledger: Option<u32>,
    /// Local hash of the signed transaction envelope, when available.
    pub envelope_hash: Option<String>,
}

impl SignedRequest {
    /// Adds the known identifiers without replacing recovery details.
    pub fn add_details(&self, details: &mut Option<serde_json::Value>) {
        if let Some(ledger) = self.ledger {
            insert_detail(details, "signature_expiration_ledger", ledger.into());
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

/// Retry guidance common to every signed request.
#[must_use]
pub fn signed_retry(ledger: Option<u32>) -> String {
    let bound = ledger.map_or_else(String::new, |n| format!(" {n}"));
    format!(
        "A signed object left the wallet, so check the operation or receipt status before retrying, or check the signature expiration ledger{bound} or time if neither status is available."
    )
}

/// The text of a refused RPC credential where an error names no endpoint. The
/// `Display` of [`NetworkError::RpcCredentialRejected`] names the endpoint.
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

/// Errors arising from network connectivity failures or protocol-level
/// rejection from Stellar RPC or Horizon endpoints.
///
/// # Secret-material policy
///
/// No field in any variant carries secret material.  `url` fields hold
/// endpoint URLs (not credentials).  `account_id` fields hold public `G…`
/// account identifiers.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetworkError {
    /// A required independent witness could not be obtained.
    #[error("{reason}")]
    WitnessUnavailable {
        /// Safe reason, containing only validated identities or endpoint authorities.
        reason: WitnessUnavailableReason,
    },
    /// The oracle disagrees with a ledger observation or with the primary
    /// simulation the action used.
    #[error(
        "{diagnostic}; the wallet did not sign or send. Retry the action; \
         if the disagreement persists, investigate both endpoints",
        diagnostic = witness_disagreement(*entry, *field, *sequence_delta)
    )]
    WitnessDivergence {
        /// Kind of ledger entry or simulation that disagrees.
        entry: crate::cross_check::WitnessEntry,
        /// Field that disagrees.
        field: crate::cross_check::WitnessField,
        /// Absolute sequence difference when comparing account sequences.
        sequence_delta: Option<u64>,
    },

    /// A field of the transaction, the ledger state the resolver rereads for
    /// it, or the intent digest it matches differs from the canonical intent
    /// its operation record stores. The reread state is the claimable balance
    /// of a claim: its asset or amount differs, or the entry is gone.
    #[error(
        "{INTENT_DIVERGENCE}; the wallet did not sign or send. Prepare the action again under its business id"
    )]
    IntentDivergence,

    /// The RPC endpoint did not respond within the configured timeout.
    ///
    /// `url` holds the RPC endpoint URL.  `timeout_secs` holds the timeout
    /// in seconds as configured or defaulted.
    #[error("RPC endpoint '{url}' timed out after {timeout_secs}s")]
    RpcTimeout {
        /// The RPC endpoint URL that timed out.
        url: String,
        /// The timeout duration in seconds.
        timeout_secs: u64,
    },

    /// The RPC endpoint was not reachable (connection refused, DNS failure,
    /// TLS error, etc.).
    ///
    /// `url` holds the RPC endpoint URL.  `reason` holds a non-secret
    /// description of the underlying network error (e.g. `"connection
    /// refused"`, `"DNS resolution failed"`).
    #[error("RPC endpoint '{url}' is unreachable: {reason}")]
    RpcUnreachable {
        /// The RPC endpoint URL that was not reachable.
        url: String,
        /// A non-secret description of the underlying network error.
        ///
        /// Named `reason` rather than `source` because the field is a
        /// free-form diagnostic string, not a typed error-source chain.
        /// Variants that preserve an error source chain do so via a
        /// dedicated `#[from] source: T` typed field (see
        /// [`InternalError::SerialisationFailed`]).
        reason: String,
    },

    /// Friendbot is not available on mainnet.
    ///
    /// This error is returned when a caller attempts to fund an account via
    /// Friendbot against a mainnet RPC endpoint.
    #[error(
        "friendbot is not available on mainnet; switch to testnet or fund the account manually"
    )]
    FriendbotMainnetForbidden,

    /// The specified account was not found on the network.
    ///
    /// `account_id` holds the public account ID (`G…` or `C…`) that was
    /// queried.  The full ID is shown for operator auditability; apply log-layer
    /// redaction before emitting to structured logs.
    #[error("account '{account_id}' was not found on the network")]
    AccountNotFound {
        /// The public account ID (`G…` or `C…`) that was not found.
        account_id: String,
    },

    /// A mainnet write reached a path that cannot carry a mainnet
    /// authorization: a build without the `mainnet-write` feature, an
    /// operation outside the mainnet scope, a staged mode, or an ordinary
    /// signing or submission entry. The configured policy engine and enrolled
    /// keys do not change this refusal.
    #[error("this mainnet write is structurally refused")]
    MainnetWriteForbidden,

    /// A write on a protected profile lacks its V1 policy engine, verified
    /// policy, enablement or profile context, or one of them changed since
    /// the wallet verified it.
    #[error("this protected write lacks its engine, policy, enablement or profile context")]
    ProtectedWriteRefused,

    /// An authorization on a protected profile did not match the action it was
    /// presented for, or a fact it binds does not hold at the moment of use.
    ///
    /// The text names no precondition, proof fact, or endpoint detail: the
    /// refusing check is logged for the operator, and the agent learns only
    /// that the authorization was refused. Distinct from
    /// [`NetworkError::MainnetWriteForbidden`], which a build without mainnet
    /// writes reports before any authorization exists.
    #[error("the protected write was refused before submission; nothing was sent")]
    ProtectedAuthorizationRefused,

    /// The process uses a headless keyring backend, and a profile with mainnet
    /// protections needs a platform keyring.
    ///
    /// A headless backend keeps every keyring entry, the audit tip anchor
    /// among them, in one file on the same host with no generation or
    /// freshness witness. Restoring an older copy of that file together with a
    /// truncated audit log makes the two agree again, so the anchor cannot
    /// prove the log was not rolled back. Audit readiness for a profile with
    /// mainnet protections and `profile enable-mainnet` refuse such a process.
    #[error(
        "a profile with mainnet protections needs a platform keyring; this process uses the \
         {backend} keyring backend (STELLAR_AGENT_KEYRING_BACKEND). Unset \
         STELLAR_AGENT_KEYRING_BACKEND and run with the platform keyring"
    )]
    ProtectedKeyringBackendUnsupported {
        /// The selected backend: `headless-env`, `headless-dpapi`, or
        /// `unrecognized` for a value that names neither.
        backend: &'static str,
    },

    /// The Horizon API returned an unexpected HTTP status code.
    ///
    /// `status` holds the HTTP status code returned by Horizon.
    #[error("Horizon API is unavailable (HTTP {status})")]
    HorizonUnavailable {
        /// The HTTP status code returned by Horizon.
        status: u16,
    },

    /// The RPC backend returned a response that could not be decoded or mapped.
    #[error("RPC method '{method}' returned a malformed response: {detail}")]
    RpcResponseMalformed {
        /// JSON-RPC method name.
        method: String,
        /// Non-secret parse or mapping detail.
        detail: String,
    },

    /// The primary and secondary RPCs disagree on an on-chain data value.
    ///
    /// Emitted by cross-RPC consistency checks (e.g. SEP-29 `config.memo_required`
    /// cross-check when `secondary_rpc` is configured).
    /// The caller MUST NOT proceed with the operation when this error is returned;
    /// the disagreement indicates either an active manipulation or a transient
    /// ledger-propagation race.  The recovery action is always to re-simulate after
    /// the disagreement clears.
    ///
    /// `context` holds a non-secret description of what diverged
    /// (e.g. `"SEP-29 config.memo_required"`).  The description MUST NOT
    /// include key material, account balances, or other sensitive data.
    #[error("{context} differs between primary and secondary RPC; re-simulate")]
    RpcDivergence {
        /// Non-secret description of the diverging value.
        context: String,
    },

    /// A Friendbot HTTP response was successful but the funded account never
    /// became visible on the queried RPC endpoint within the verification
    /// window.
    ///
    /// `account_id` holds the public account ID (`G…`) that was funded. The
    /// full ID is shown for operator auditability, matching
    /// [`NetworkError::AccountNotFound`]. `waited_secs` holds the elapsed
    /// verification time so the operator can tell a slow-but-progressing
    /// network from Friendbot silently failing.
    #[error(
        "Friendbot funded account '{account_id}' but it did not become visible on RPC \
         within {waited_secs}s"
    )]
    FriendbotFundingNotConfirmed {
        /// The public account ID (`G…`) that was funded but not yet visible.
        account_id: String,
        /// Seconds spent polling before giving up.
        waited_secs: u64,
    },

    /// Friendbot reports that the account is already funded or already exists.
    ///
    /// HTTP 400 carries `already funded` for an account at or above the
    /// starting balance, or `createAccountAlreadyExist` for an account created
    /// by an earlier attempt. Both tokens match without regard to ASCII case.
    /// The account is usable; check its balance before continuing.
    ///
    /// `account_id` holds the public account ID (`G…`), shown in full for
    /// operator auditability, matching [`NetworkError::AccountNotFound`].
    #[error(
        "account '{account_id}' is already funded or was created by an earlier Friendbot attempt; check its balance before continuing"
    )]
    FriendbotAccountAlreadyFunded {
        /// The public account ID (`G…`) Friendbot refused to fund.
        account_id: String,
    },

    /// The RPC endpoint reports a network passphrase that differs from the one
    /// the caller declared, and is not mainnet.
    ///
    /// The submit layer derives the target network from the endpoint, so a
    /// disagreement means the transaction would land on a network other than
    /// the one the caller reasoned about.
    ///
    /// Both passphrases are redacted on the way to `Display`: only the two
    /// canonical public constants are shown verbatim; any other value renders
    /// as `<other network>`, so a private or custom-network passphrase never
    /// reaches an error surface. `server` holds only that class of the
    /// endpoint's passphrase, so `Debug` never renders the endpoint's value
    /// either.
    #[error(
        "the RPC endpoint serves network '{}' but '{}' was declared; refusing to submit",
        .server,
        render_network_passphrase(.expected)
    )]
    EndpointNetworkMismatch {
        /// The network passphrase the caller declared.
        expected: String,
        /// The class of the network passphrase the endpoint reported.
        server: ReportedPassphrase,
    },

    /// The RPC endpoint's network identity could not be determined within the
    /// submission deadline.
    ///
    /// The endpoint identity probe is fail-closed: without a confirmed network
    /// passphrase the submit layer cannot establish which network the envelope
    /// would land on, so the submission is refused rather than sent blind.
    ///
    /// `url` is authority-only (scheme://host\[:port\]).
    #[error("the network identity of RPC endpoint '{url}' could not be determined; not submitting")]
    EndpointIdentityUnavailable {
        /// The RPC endpoint URL, redacted to authority-only form.
        url: String,
    },

    /// A read before the send did not answer within the pre-send budget.
    ///
    /// The reads that precede a send, the endpoint identity probe and the
    /// signer-set read among them, share one fixed budget that starts with
    /// the first of them. The submission's own timeout bounds only the send
    /// and the confirmation poll. A read the budget cuts, or one that fails
    /// at or after the budget's end prevents this transaction submission.
    ///
    /// `read` is the wallet's fixed name for the read and never carries
    /// endpoint text.
    #[error(
        "the {read} did not answer within the pre-send budget of {budget_secs} s; nothing was sent"
    )]
    PreSendTimeout {
        /// The wallet's fixed name for the read.
        read: String,
        /// The pre-send budget in seconds.
        budget_secs: u64,
    },

    /// The RPC endpoint is not ready for a transaction: it reports a status
    /// other than healthy, it does not supply a valid close time for its
    /// latest ledger, or that close time lies too far from the host clock.
    ///
    /// A value ceremony reads the account it signs against only after the
    /// endpoint passes this check, so a stalled or lagging endpoint never
    /// supplies the sequence, the fee, or the policy views of an envelope.
    ///
    /// The reason names the failed check and never carries the endpoint URL
    /// or a credential; text the endpoint supplies enters it scrubbed.
    #[error("the endpoint is not ready for a transaction: {reason}")]
    EndpointNotReady {
        /// Which check failed and what it observed.
        reason: String,
    },

    /// A protected profile probe reports a protocol version outside the range
    /// this release supports.
    ///
    /// A release adds a protocol version to its supported range only after
    /// its testnet acceptance tests ran against that version. Standard testnet
    /// and matching custom-passphrase probes log a warning outside the range.
    /// Ordinary submission refuses an endpoint reporting
    /// mainnet with [`NetworkError::MainnetWriteForbidden`] before this check
    /// runs; authorized mainnet submission refuses a version outside the
    /// range.
    #[error(
        "the RPC endpoint runs protocol version {protocol_version}, outside the supported \
         range {supported_min} to {supported_max}; not submitting"
    )]
    UnsupportedProtocolVersion {
        /// The protocol version the endpoint reported.
        protocol_version: u32,
        /// The lowest supported protocol version.
        supported_min: u32,
        /// The highest supported protocol version.
        supported_max: u32,
    },

    /// A signature on the envelope verifies under the mainnet network id
    /// while the endpoint serves another network.
    ///
    /// An envelope signed for mainnet is a mainnet authorization wherever it
    /// is relayed.
    #[error(
        "the envelope carries a signature produced for mainnet and the endpoint \
         serves another network; not submitting"
    )]
    EnvelopeSignedForMainnet,

    /// A signature on the envelope verifies under neither the endpoint's
    /// network id nor mainnet's, for any ed25519 signer of the transaction's
    /// source accounts.
    #[error(
        "transaction_xdr must contain signatures that verify against a source-account \
         signer on the selected network; rebuild and sign the envelope for that network."
    )]
    EnvelopeSignatureUnverifiable,

    /// A transaction of the envelope carries no signatures.
    ///
    /// Signature-network binding has nothing to verify there, and the network
    /// would reject the transaction after the round trip; the submit layer
    /// refuses before sending.
    #[error("{missing}; sign it before submitting")]
    EnvelopeUnsigned {
        /// Which transaction lacks its signatures.
        missing: MissingSignatures,
    },

    /// The RPC credential read from or written to the keyring breaks the
    /// value rules: empty, longer than 1024 bytes, holding a control
    /// character, or only dots for a path placement.
    ///
    /// `entry` names the keyring entry as `service/account`, public
    /// metadata. No field holds any part of the value.
    #[error(
        "the RPC credential in keyring entry '{entry}' {reason}; store the provider's key, \
         at most 1024 bytes, without control characters and not `.` or `..` in a path, with \
         `{command}`",
        command = ENROLL_RPC_CREDENTIAL_COMMAND
    )]
    RpcCredentialInvalid {
        /// The keyring entry as `service/account`.
        entry: String,
        /// The rule the value breaks.
        reason: crate::profile::schema::RpcCredentialDefect,
    },

    /// An RPC client cannot carry the credential: the value breaks the value
    /// rules, the placement breaks the name rules, or the endpoint URL
    /// carries a username or password.
    ///
    /// No field holds any part of the value or the URL.
    #[error(
        "the RPC credential {reason}, so it cannot be sent; correct the stored value with \
         `{command}`, or the placement or the endpoint URL in the profile file",
        command = ENROLL_RPC_CREDENTIAL_COMMAND
    )]
    RpcCredentialUnusable {
        /// The defect that prevents sending the credential.
        reason: crate::profile::schema::RpcCredentialDefect,
    },

    /// The RPC endpoint answered a request with HTTP 401
    /// or 403, which no retry changes.
    ///
    /// `url` is authority-only (scheme://host\[:port\]).
    #[error(
        "RPC endpoint '{url}' answered a request with HTTP {status}; \
         check the credential the profile configures for this endpoint"
    )]
    RpcCredentialRejected {
        /// The RPC endpoint URL, redacted to authority-only form.
        url: String,
        /// The HTTP status of the answer, 401 or 403.
        status: u16,
    },

    /// An account read answers from a ledger below the readiness ledger of
    /// the same endpoint, so the answer cannot describe the observed state.
    ///
    /// # Wire code
    ///
    /// `"account.ledger_regressed"`.
    #[error(
        "the account read answers from ledger {latest_ledger}, below the endpoint's readiness \
         ledger {readiness_ledger}"
    )]
    AccountLedgerRegressed {
        /// The latest ledger of the account answer.
        latest_ledger: u32,
        /// The latest ledger of the readiness report.
        readiness_ledger: u32,
    },
}

/// Safe classifications of an unavailable cross-check witness.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WitnessUnavailableReason {
    /// The profile has no oracle.
    #[error(
        "cross-check unavailable: this action requires the oracle endpoint and the profile \
         sets no oracle_provider_url; set oracle_provider_url and [providers.oracle] in the \
         profile file"
    )]
    OracleNotConfigured,
    /// The asset has no threshold.
    ///
    /// Protected profiles require a signed token threshold; standard profiles
    /// may use the profile threshold table.
    #[error(
        "cross-check unavailable: no cross-check threshold applies to asset '{asset}'; for \
         a protected profile add \"{asset}\" = \"{}\" under cross_check_thresholds in the \
         [protections] or [mainnet] table of the policy and sign the policy again; \
         for any other profile add it to the [cross_check_thresholds] table of the profile file",
        crate::cross_check::SMALLEST_TOKEN_THRESHOLD
    )]
    NoThresholdForAsset {
        /// Canonical asset without a threshold.
        asset: crate::asset_id::CanonicalAsset,
    },
    /// The oracle client could not be built from `oracle_provider_url`.
    #[error(
        "cross-check unavailable: the client for oracle '{authority}' could not be built; \
         correct oracle_provider_url in the profile file"
    )]
    ClientConstruction {
        /// Redacted oracle authority.
        authority: String,
    },
    /// The oracle serves a network other than the profile's.
    #[error(
        "cross-check unavailable: oracle '{authority}' serves a network other than the \
         profile's; correct oracle_provider_url in the profile file"
    )]
    IdentityNetworkMismatch {
        /// Redacted oracle authority.
        authority: String,
    },
    /// The oracle did not establish its network identity.
    #[error(
        "cross-check unavailable: oracle '{authority}' did not establish its network \
         identity; check that the endpoint is reachable, then retry"
    )]
    IdentityUnavailable {
        /// Redacted oracle authority.
        authority: String,
    },
    /// The oracle advertises a protocol version outside the supported range.
    #[error(
        "cross-check unavailable: oracle '{authority}' runs an unsupported protocol \
         version; choose another oracle endpoint"
    )]
    IdentityProtocolUnsupported {
        /// Redacted oracle authority.
        authority: String,
    },
    /// An oracle request did not complete within the attempt budget.
    #[error(
        "cross-check unavailable: oracle '{authority}' did not answer within {seconds}s; \
         retry, or check the endpoint"
    )]
    DeadlineExhausted {
        /// Redacted oracle authority.
        authority: String,
        /// Attempt budget in seconds.
        seconds: u64,
    },
    /// Every read attempt ended in a transport fault.
    #[error(
        "cross-check unavailable: oracle '{authority}' could not be read after {attempts} \
         attempts; retry, or check the endpoint"
    )]
    Transport {
        /// Redacted oracle authority.
        authority: String,
        /// Completed read attempts.
        attempts: u32,
    },
    /// The oracle answered with a body, an error object, or entries the wallet cannot use.
    #[error(
        "cross-check unavailable: oracle '{authority}' returned an answer the wallet could \
         not use; choose another oracle endpoint"
    )]
    InvalidAnswer {
        /// Redacted oracle authority.
        authority: String,
    },
    /// The transaction the witness is bound to does not match the
    /// observations it compares: its source, its sequence, its operation, its
    /// memo, or a Soroban payment's authorization differs from what the action
    /// read, or its economic value differs from the value the requirement rule
    /// decides on.
    #[error(
        "{diagnostic}; the wallet did not sign or send. Build the action again",
        diagnostic = envelope_mismatch(part)
    )]
    EnvelopeMismatch {
        /// `source`, `sequence`, `operation`, `memo`, `value`, `envelope`, or
        /// `authorization`.
        part: &'static str,
    },
}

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

/// The class of a network passphrase an endpoint reported: the testnet
/// passphrase, the mainnet passphrase, or `<other network>`.
///
/// It keeps no other part of the reported value, so neither `Display` nor the
/// derived `Debug` can render a private or server-chosen passphrase.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReportedPassphrase(&'static str);

impl ReportedPassphrase {
    /// The class of `passphrase`: the canonical testnet or mainnet constant,
    /// or `<other network>` for any other value.
    #[must_use]
    pub fn from_reported(passphrase: &str) -> Self {
        Self(render_network_passphrase(passphrase))
    }

    /// The class as text: one of the two canonical passphrases, or
    /// `<other network>`.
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

/// Renders a network passphrase for inclusion in an error message.
///
/// The two canonical Stellar passphrases are public protocol constants and
/// render verbatim, so an operator can read a mismatch directly. Any other
/// value (a private network, a staging chain, an operator's own passphrase)
/// renders as `<other network>`: the identity of a non-public network is not
/// this crate's to disclose through an error surface that may be logged or
/// forwarded to an agent.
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
    /// Returns the stable wire-format subcode for this network error.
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

/// The refusal detail every sign-only mainnet refusal carries.
///
/// The text embeds the code of [`NetworkError::MainnetWriteForbidden`], so a
/// signing refusal correlates with the write refusals of the CLI, the MCP
/// server, and the submit layer. The x402 payment refusal and the SEP-43 and
/// SEP-53 tool refusals use this one constant.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::error::{MAINNET_SIGNING_REFUSAL_DETAIL, NetworkError};
///
/// assert!(MAINNET_SIGNING_REFUSAL_DETAIL.contains(NetworkError::MainnetWriteForbidden.code()));
/// ```
pub const MAINNET_SIGNING_REFUSAL_DETAIL: &str =
    "signing is structurally refused on mainnet (network.mainnet_write_forbidden)";

// ──────────────────────────────────────────────────────────────────────────────
// Auth errors
// ──────────────────────────────────────────────────────────────────────────────

/// Why a keyring read found no usable entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyringMissingCause {
    /// The store holds no entry at the configured coordinate.
    MissingEntry,
    /// The session has no platform credential store.
    NoDefaultStore,
    /// The entry exists and its value is not an S-strkey.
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

/// Errors arising from keyring access or signing authentication.
///
/// # Secret-material policy
///
/// No field in any variant carries secret material or a keyring coordinate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// The keyring is locked and must be unlocked before use.
    #[error("the keyring is locked; unlock it before proceeding")]
    KeyringLocked,

    /// A credential store operation failed.
    ///
    /// The detail contains only fixed diagnostic labels and extracted numeric
    /// codes. It must never contain credentials or upstream error formatting.
    #[error("keyring operation failed: {detail}")]
    KeyringPlatformError {
        /// Safe operation, store, and cause diagnostic.
        detail: String,
    },

    /// Windows Credential Manager refused access because the current process
    /// has no interactive logon session.
    ///
    /// Maps from `keyring_core::Error::NoStorageAccess(_)` specifically when
    /// the underlying `windows-native-keyring-store` backend reports Win32
    /// `ERROR_NO_SUCH_LOGON_SESSION` (1312); the platform crate's `Display`
    /// text for that case is `"Windows ERROR_NO_SUCH_LOGON_SESSION"`, the only
    /// signal available across the crate boundary (the inner platform-error
    /// type is not public). Other `NoStorageAccess` causes keep mapping to
    /// [`AuthError::KeyringPlatformError`].
    ///
    /// Windows Credential Manager requires an interactive logon session:
    /// non-interactive contexts (a Windows service, an SSH session, a
    /// scheduled task) cannot access it, and the same operator credentials
    /// unlock fine from an interactive desktop session. The condition affects
    /// reads and writes alike, so keyring writes (`profile enroll-signer`,
    /// `profile rotate-*`) classify through the same mapping as reads. The
    /// message names the `STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi`
    /// escape hatch for deployments that cannot obtain an interactive
    /// session. Carries no fields; no secret material crosses the variant
    /// boundary.
    #[error(
        "Windows Credential Manager requires an interactive logon session; \
         this process is running in a non-interactive session (service, SSH, \
         or scheduled task) and cannot access the credential store; run the \
         command from an interactive desktop session, or set \
         STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi to use the DPAPI \
         file-backed headless keyring instead"
    )]
    KeyringInteractiveSessionRequired,

    /// A keyring read found no usable entry.
    ///
    /// `cause` tells the conditions apart; the error holds no keyring
    /// coordinate.
    #[error("{cause}")]
    KeyringNotFound {
        /// Why the read found no usable entry.
        cause: KeyringMissingCause,
    },

    /// The headless keyring backend the environment selects cannot be set up
    /// from its configuration.
    ///
    /// Covers an unrecognized `STELLAR_AGENT_KEYRING_BACKEND` value, a
    /// missing or malformed `STELLAR_AGENT_HEADLESS_KEYRING_KEY`, a backend
    /// the platform does not support, and an undeterminable state directory.
    /// The operator fixes the environment; no keyring entry is involved.
    ///
    /// `detail` names the variable or condition at fault and never carries
    /// the key value.
    #[error("headless keyring configuration is invalid: {detail}")]
    KeyringConfigInvalid {
        /// The configuration fault, without secret material.
        detail: String,
    },

    /// The user refused the signing request on the hardware device.
    #[error("the user refused the signing request on the hardware device")]
    HardwareUserRefused,

    /// The protected profile has no valid enrolled signer pin.
    #[error("{}", if *reason == "malformed" {
        format!("profile `{profile}` has a malformed `mcp_signer_default.account`; correct the profile file, then run `{}`", enroll_signer_command(profile, ENROLL_SIGNER_OPTIONS))
    } else {
        format!("profile `{profile}` has no enrolled signer identity; run `{}` first", enroll_signer_command(profile, ENROLL_SIGNER_OPTIONS))
    })]
    EnrolledSignerUnpinned {
        /// The selected profile name.
        profile: String,
        /// The invalid pin class: placeholder or malformed.
        reason: &'static str,
    },

    /// The enrolled signer identity cannot serve as a protected signer: the
    /// stored profile disagrees with the loaded one, or the identity record
    /// is absent, unreadable, or names another key, role, profile, chain or owner.
    ///
    /// `reason` is one of `disk_disagreement`, `missing`, `malformed`,
    /// `unsupported_version`, `malformed_key`, `unsupported_role`,
    /// `pin_mismatch`, `public_key_mismatch`, `fee_source_mismatch`,
    /// `bound_elsewhere`, `unbound`, `owner_required`, `owner_mismatch`, or
    /// `binding_signature_invalid`.
    ///
    /// For `public_key_mismatch` and `fee_source_mismatch`, `enrolled` carries
    /// the profile's enrolled signer G-strkey so the refusal tells the operator
    /// which address to pass as the source, and `source_flag`, when set, names
    /// the flag that takes it. `--repair-identity` appears only
    /// for missing or malformed record reasons, and `bind-signer` only for
    /// unbound signer or rotated-owner reasons.
    ///
    /// # Wire code
    ///
    /// `"auth.enrolled_identity_unusable"`.
    #[error(
        "{}",
        format_enrolled_identity_unusable(profile, reason, enrolled.as_deref(), *source_flag)
    )]
    EnrolledIdentityUnusable {
        /// The selected profile name.
        profile: String,
        /// Which rule the identity breaks.
        reason: &'static str,
        /// The enrolled signer G-strkey for source-mismatch reasons.
        enrolled: Option<String>,
        /// The verb's source flag a source-mismatch refusal names, such as
        /// `--source` or `--from`. `None` names no flag.
        source_flag: Option<&'static str>,
    },

    /// The resolved signer differs from the protected profile's enrolled key.
    #[error("signer `{derived}` is not the enrolled signer `{enrolled}` of profile `{profile}`")]
    EnrolledSignerMismatch {
        /// The selected profile name.
        profile: String,
        /// The enrolled public key.
        enrolled: String,
        /// The resolved public key.
        derived: String,
    },

    /// The signing key's derived public key does not match the identity the
    /// command expects.
    ///
    /// `what` names that identity: a flag such as `--source`, `--sponsor`, or
    /// `--expect-rule-signer`, or a description such as `the expected signing
    /// account`, `the cached signing public key`, or `the keyring entry's
    /// account`. `expected` holds a G-strkey, the caller's original hex public
    /// key, or an expected input kind. `got` holds the public key derived from
    /// the signing key (software) or fetched from the device (hardware).
    /// When the lazy keyring construction rejects an invalid G-strkey,
    /// `expected` holds `a G-strkey` and `got` holds `invalid public account`.
    /// None carries secret material.
    #[error("signing key public key '{got}' does not match {what} '{expected}'")]
    SignerKeyMismatch {
        /// The identity `expected` stands for, rendered in the message.
        what: &'static str,
        /// The caller-supplied, profile, or cached public identity, or expected kind.
        expected: String,
        /// The public key derived from or fetched via the signing key, or the
        /// invalid public account sentinel.
        got: String,
    },

    /// The signing key's kind cannot fulfil the requested signing primitive.
    ///
    /// Each signer primitive is bound to a specific signer kind:
    /// `sign_tx_payload` and `sign_auth_digest` are ed25519-signer primitives;
    /// `sign_webauthn_assertion` is a passkey-signer primitive. Asking a
    /// software ed25519 signer to produce a WebAuthn assertion (or vice-versa)
    /// is a category error caught at the trait-impl boundary.
    ///
    /// `signer_kind` is a `&'static str` operator-safe taxonomy label
    /// (`"software"`, `"hardware"`, `"keyring"`, `"passkey"`); no secret material.
    /// `requested_primitive` names the trait method the signer was asked to fulfil.
    ///
    /// Distinct from [`AuthError::SignerKeyMismatch`] (pubkey-derivation
    /// mismatch: same kind, different pubkey).
    #[error("signer kind '{signer_kind}' cannot fulfil '{requested_primitive}'")]
    SignerKindMismatch {
        /// Operator-safe taxonomy label for the signer's kind.
        signer_kind: &'static str,
        /// The trait method the signer was asked to fulfil.
        requested_primitive: &'static str,
    },
}

fn format_enrolled_identity_unusable(
    profile: &str,
    reason: &str,
    enrolled: Option<&str>,
    source_flag: Option<&str>,
) -> String {
    match reason {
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
    /// Returns the stable wire-format subcode for this auth error.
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
            Self::EnrolledSignerMismatch { .. } => "auth.enrolled_signer_mismatch",
            Self::EnrolledIdentityUnusable { .. } => "auth.enrolled_identity_unusable",
            Self::SignerKeyMismatch { .. } => "auth.signer_key_mismatch",
            Self::SignerKindMismatch { .. } => "auth.signer_kind_mismatch",
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// WalletState errors
// ──────────────────────────────────────────────────────────────────────────────

/// Errors representing unexpected or invalid hardware-wallet or keyring state.
///
/// These differ from [`AuthError`] in that they describe a physical or
/// environmental condition (device not found, device timeout, wrong app) rather
/// than an authentication rejection.
///
/// # Secret-material policy
///
/// No field in any variant carries secret material.  `expected`/`got` fields
/// in `HardwareWrongApp` hold application-name strings.  `detail` in
/// `KeyringCorrupted` holds a non-secret diagnostic string.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WalletStateError {
    /// No hardware wallet device was found.
    #[error("no hardware wallet device was found; connect the device and try again")]
    HardwareNotFound,

    /// The hardware wallet device timed out.
    #[error("the hardware wallet device timed out; confirm the device is responsive")]
    HardwareTimeout,

    /// The hardware wallet device has the wrong application open.
    ///
    /// `expected` holds the name of the application that should be open.
    /// `got` holds the name (or identifier) of the application currently open.
    #[error("hardware wallet has wrong app open (expected '{expected}', got '{got}')")]
    HardwareWrongApp {
        /// The name of the application that should be open on the device.
        expected: String,
        /// The name or identifier of the application currently open.
        got: String,
    },

    /// The hardware wallet has blind signing disabled in the Stellar app
    /// settings.
    ///
    /// Blind signing must be enabled in the Stellar Ledger app before signing
    /// a transaction hash (hash-signing mode). The user must open the Stellar
    /// app settings on the device, enable "Allow blind signing", and retry.
    ///
    /// Maps `stellar_ledger::Error::BlindSigningModeNotEnabled` to a distinct,
    /// actionable taxonomy entry rather than collapsing it into `HardwareWrongApp`.
    /// The user-facing message differs: wrong-app tells the user to switch apps;
    /// blind-signing-disabled tells them to change a setting within the correct app.
    ///
    /// # Wire code
    ///
    /// `"wallet_state.hardware_blind_signing_disabled"`
    #[error(
        "blind signing is disabled on the Ledger Stellar app; \
        enable it in the app settings and retry"
    )]
    HardwareBlindSigningDisabled,

    /// The keyring store is corrupted and cannot be read.
    ///
    /// `detail` holds a non-secret diagnostic string describing the nature of
    /// the corruption (e.g. `"invalid CBOR encoding"`, `"checksum mismatch"`).
    #[error("keyring store is corrupted and cannot be read: {detail}")]
    KeyringCorrupted {
        /// A non-secret diagnostic string describing the nature of the corruption.
        detail: String,
    },

    /// The browser-handoff WebAuthn bridge is unavailable.
    ///
    /// Returned when the wallet cannot dispatch a WebAuthn ceremony to the
    /// operator's browser via the approval spine. Typical causes:
    /// - The local approval HTTP listener is not running.
    /// - The configured browser command failed to launch.
    ///
    /// # Wire code
    ///
    /// `"wallet_state.platform_authenticator_unavailable"`
    ///
    /// # Stability
    ///
    /// The variant name is retained for semver stability. The "platform
    /// authenticator" wording in the wire code refers to the WebAuthn ceremony
    /// as a whole, regardless of which surface (in-process FFI vs. browser
    /// handoff) drives it.
    #[error("WebAuthn browser-handoff bridge is not available on this system")]
    PlatformAuthenticatorUnavailable,

    /// An unexpected internal error occurred in the WebAuthn browser-handoff
    /// bridge.
    ///
    /// `reason` is an operator-safe diagnostic string (no credential bytes,
    /// no signature bytes, no secret material).
    ///
    /// # Wire code
    ///
    /// `"wallet_state.platform_authenticator_error"`
    ///
    /// # Stability
    ///
    /// Variant name retained for semver stability. The "platform authenticator"
    /// wording refers to the WebAuthn ceremony as a whole, regardless of the
    /// underlying transport.
    #[error("WebAuthn browser-handoff bridge error: {reason}")]
    PlatformAuthenticatorError {
        /// Operator-safe diagnostic string. Must not contain raw cryptographic
        /// material.
        reason: String,
    },

    /// The requested passkey credential was not found in the authenticator's
    /// secure storage.
    ///
    /// Returned when the platform authenticator cannot locate a credential
    /// matching any entry in the `allow_credentials` list. The wallet's
    /// `PasskeyCredentialRecord` store may be out of sync with the platform
    /// authenticator (e.g. the credential was deleted from the Secure Enclave
    /// after the wallet record was written).
    ///
    /// # Wire code
    ///
    /// `"wallet_state.passkey_credential_not_found"`
    #[error(
        "passkey credential not found on the platform authenticator; re-register the credential"
    )]
    PasskeyCredentialNotFound,

    /// The wallet unlock ceremony failed before a signing window could be
    /// opened.
    ///
    /// Raised when [`crate::wallet::Wallet::unlock`] rejects the request, for
    /// example a profile `unlock_ttl_seconds` outside the permitted
    /// `(0, MAX_TTL_SECONDS]` range (refused, never clamped), or an mlock
    /// refusal under `MlockRequired::True`. This is wallet-lifecycle state,
    /// distinct from an authentication rejection ([`AuthError`]) and from a
    /// missing keyring coordinate ([`AuthError::KeyringNotFound`]).
    ///
    /// `detail` carries the [`crate::wallet::WalletLifecycleError`] `Display`
    /// text. The `Display`-text-in-`detail` shape is chosen over a `#[source]`
    /// field for wire-envelope uniformity with the sibling
    /// [`WalletStateError::KeyringCorrupted`] and
    /// [`WalletStateError::PlatformAuthenticatorError`] variants, all of which
    /// carry an operator-safe diagnostic string. `WalletLifecycleError`
    /// guarantees that no variant surfaces secret material (see its module
    /// documentation), so forwarding its `Display` text carries no seed bytes.
    ///
    /// # Wire code
    ///
    /// `"wallet_state.unlock_failed"`.
    #[error("wallet unlock failed: {detail}")]
    UnlockFailed {
        /// Operator-safe diagnostic string from `WalletLifecycleError`. Carries
        /// no secret material.
        detail: String,
    },

    /// The system clock cannot supply a Unix timestamp in milliseconds.
    ///
    /// Raised by the clock the protected authorization store, the signing
    /// points, and the submit gate share. The wire code is the one every
    /// command reports for a clock it cannot read.
    ///
    /// # Wire code
    ///
    /// `"wallet.clock_error"`.
    #[error("system clock error: {detail}")]
    ClockError {
        /// Operator-safe diagnostic string. Carries no secret material.
        detail: String,
    },
}

impl WalletStateError {
    /// The `wallet.clock_error` refusal for a clock read that failed with a
    /// [`crate::wallet::WalletLifecycleError`], carrying the lifecycle error's
    /// text. The lifecycle error carries no secret material.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::error::WalletStateError;
    /// use stellar_agent_core::wallet::WalletLifecycleError;
    ///
    /// let lifecycle = WalletLifecycleError::ClockError {
    ///     detail: "system clock is before UNIX_EPOCH".to_owned(),
    ///     source: None,
    /// };
    /// let error = WalletStateError::clock_error(&lifecycle);
    /// assert_eq!(error.code(), "wallet.clock_error");
    /// assert_eq!(
    ///     error.to_string(),
    ///     "system clock error: wallet clock error: system clock is before UNIX_EPOCH"
    /// );
    /// ```
    #[must_use]
    pub fn clock_error(error: &crate::wallet::WalletLifecycleError) -> Self {
        Self::ClockError {
            detail: error.to_string(),
        }
    }

    /// Returns the stable wire-format subcode for this wallet-state error.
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

// ──────────────────────────────────────────────────────────────────────────────
// Protocol errors
// ──────────────────────────────────────────────────────────────────────────────

/// Errors arising from XDR encoding/decoding or Soroban protocol violations.
///
/// # Secret-material policy
///
/// No field in any variant carries secret material.  `detail` fields hold
/// non-secret diagnostic strings (XDR error descriptions, field names).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// XDR codec operation (encode or decode) failed, constructed directly
    /// with a free-form diagnostic string.
    ///
    /// `detail` holds a non-secret diagnostic string describing which XDR
    /// type or field failed to encode / decode (e.g. `"TransactionEnvelope:
    /// unexpected discriminant 42"`).
    #[error("XDR codec operation failed: {detail}")]
    XdrCodecFailed {
        /// A non-secret diagnostic string describing the XDR codec failure.
        detail: String,
    },
}

impl ProtocolError {
    /// Returns the stable wire-format subcode for this protocol error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::XdrCodecFailed { .. } => "protocol.xdr_codec_failed",
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Ledger errors
// ──────────────────────────────────────────────────────────────────────────────

/// Errors representing on-chain ledger-state pre-condition failures.
///
/// These are typically surfaced after a preflight or simulation step confirms
/// that the ledger state does not allow the requested operation.
///
/// # Secret-material policy
///
/// No field carries secret material.  `asset` fields hold asset codes or
/// descriptors.  `account`/`destination` fields hold public account IDs
/// (`G…`/`C…`).  `have`/`need` fields hold amount strings.  `op` and
/// `result_code` fields hold operation names and ledger result-code strings.
/// Full account IDs are included in `Display` output for operator
/// auditability; apply log-layer redaction before emitting to structured logs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LedgerError {
    /// The source account does not have sufficient balance to cover the
    /// operation plus the base reserve.
    ///
    /// `asset` holds the asset code (e.g. `"XLM"`, `"USDC:GA…"`).
    /// `have` holds the available and `need` the required balance, each as a
    /// decimal amount in the unit of the asset. A ledger result names no
    /// amount and uses [`Self::PaymentUnderfunded`].
    #[error("insufficient balance: have {have} {asset}, need {need} {asset}")]
    InsufficientBalance {
        /// The asset code or descriptor for the asset with insufficient balance.
        asset: String,
        /// The available balance as a string.
        have: String,
        /// The required balance as a string.
        need: String,
    },

    /// The network refused a sent payment because the source account does not
    /// hold enough of the asset. The result names neither the amounts nor the
    /// asset.
    ///
    /// Shares the code of [`Self::InsufficientBalance`].
    #[error(
        "insufficient balance of {}",
        asset.as_deref().unwrap_or("the payment's asset")
    )]
    PaymentUnderfunded {
        /// The asset of the wallet's own payment, `"XLM"` or `"CODE:Gissuer"`;
        /// `None` when the failed operation is not known.
        asset: Option<String>,
    },

    /// The destination account address is invalid for the requested operation
    /// (e.g. does not exist on-chain when required).
    ///
    /// `destination` holds the public account ID (`G…`/`C…`) that was
    /// invalid.  Full ID shown for operator auditability; apply log-layer
    /// redaction before emitting to structured logs.
    #[error("destination '{destination}' is not a valid destination for this operation")]
    DestinationInvalid {
        /// The public account ID (`G…`/`C…`) that was invalid as a destination.
        destination: String,
    },

    /// A required trustline is missing on an account.
    ///
    /// `asset` holds the asset code or descriptor.  `account` holds the
    /// public account ID (`G…`/`C…`) that is missing the trustline.
    #[error("account '{account}' is missing a trustline for asset '{asset}'")]
    TrustlineMissing {
        /// The asset code or descriptor for which the trustline is missing.
        asset: String,
        /// The public account ID (`G…`/`C…`) that is missing the trustline.
        account: String,
    },

    /// A Stellar operation failed with a ledger-level result code.
    ///
    /// `op` holds the operation type name (e.g. `"Payment"`,
    /// `"ChangeTrust"`).  `result_code` holds the ledger result-code string
    /// (e.g. `"op_no_trust"`, `"op_underfunded"`).
    #[error("operation '{op}' failed with result code '{result_code}'")]
    OpFailed {
        /// The operation type name.
        op: String,
        /// The ledger result-code string.
        result_code: String,
    },
}

impl LedgerError {
    /// Returns the stable wire-format subcode for this ledger error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InsufficientBalance { .. } | Self::PaymentUnderfunded { .. } => {
                "ledger.insufficient_balance"
            }
            Self::DestinationInvalid { .. } => "ledger.destination_invalid",
            Self::TrustlineMissing { .. } => "ledger.trustline_missing",
            Self::OpFailed { .. } => "ledger.op_failed",
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Submission-error helpers
// ──────────────────────────────────────────────────────────────────────────────

/// Redacts a transaction hash to first-8-last-8 for use in `Display` impls
/// and error messages.
///
/// Returns the full hash unchanged when it is 16 characters or shorter (only
/// for very short test values; real hashes are 64 hex characters).
fn redact_tx_hash_display(hash: &str) -> String {
    if hash.len() > 16 {
        crate::hex::redact_hex_first8_last8(hash)
    } else {
        hash.to_owned()
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Submission errors
// ──────────────────────────────────────────────────────────────────────────────

/// The reason a Soroban auth-entry fingerprint check failed.
///
/// Closed-set enum: the type is structurally incapable of carrying auth-entry
/// bytes, signature bytes, or account strkeys.  Every label is a public
/// diagnostic string with no secret content; the no-secret guarantee is
/// structural, not reviewer-trust.
///
/// Used by [`SubmissionError::AuthMismatch`] (network-crate / external-submit
/// paths) and `SaError::AuthMismatch` (smart-account submit path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AuthMismatchReason {
    /// The envelope carries a `OperationBody::InvokeHostFunction` with a
    /// different number of auth entries than the expected fingerprint.
    ///
    /// Produced when `actual_count != expected_count` in
    /// `verify_auth_entries_unchanged`; covers both "entry was added" and
    /// "entry was removed" cases (the ordered-compare model collapses both
    /// to this single count-mismatch discriminant rather than requiring a
    /// diff algorithm).
    EntryCountMismatch,
    /// The entry count matches but at least one entry's XDR digest differs
    /// from the expected fingerprint (covers: nonce change, invocation swap,
    /// signature substitution, credential-address swap, reorder).
    EntryMutated,
    /// The envelope is not a single-operation `InvokeHostFunction` transaction.
    ///
    /// Auth-entry verification requires a single-op [`InvokeHostFunction`] (CAP-46 already restricts
    /// Soroban transactions to at most one `InvokeHostFunction`; this variant
    /// fires for multi-op envelopes, `TxFeeBump` envelopes, or envelopes whose
    /// sole operation is not `InvokeHostFunction`).
    ///
    /// [`InvokeHostFunction`]: stellar_xdr::OperationBody::InvokeHostFunction
    NotSingleInvokeHostFunction,
}

impl AuthMismatchReason {
    /// Returns the stable public label for this reason.
    ///
    /// The label is a fixed, secret-free string suitable for use in wire codes,
    /// audit-log fields, and operator-facing diagnostics.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::error::AuthMismatchReason;
    /// assert_eq!(AuthMismatchReason::EntryMutated.label(), "entry_mutated");
    /// ```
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

/// Errors arising from transaction submission to the Stellar network.
///
/// # Secret-material policy
///
/// No field carries secret material.  `hash` fields hold transaction hash
/// strings (public identifiers).  `detail` fields hold non-secret diagnostic
/// strings.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SubmissionError {
    /// The transaction's sequence number is no longer current; the account's
    /// ledger sequence has advanced since the transaction was built.
    #[error(
        "the transaction sequence number is stale; rebuild the transaction with the current sequence"
    )]
    SequenceNumberStale,

    /// The transaction envelope is malformed and was rejected by the network.
    ///
    /// `detail` holds a non-secret diagnostic string (e.g. `"invalid
    /// source account"`, `"fee exceeds u32::MAX"`).
    #[error("the transaction is malformed: {detail}")]
    TxMalformed {
        /// A non-secret diagnostic string describing why the transaction is malformed.
        detail: String,
    },

    /// The transaction was already submitted (duplicate hash).
    ///
    /// `hash` holds the transaction hash as a hex string. Display output
    /// redacts to first-8-last-8; the field itself stores the full hash for
    /// callers that need it.
    #[error(
        "transaction '{redacted}' was already submitted",
        redacted = redact_tx_hash_display(hash)
    )]
    TxAlreadySubmitted {
        /// The hex-encoded transaction hash (public identifier). The variant's Display
        /// impl redacts this to first-8-last-8 automatically; callers reading the field
        /// directly must apply redaction before logging.
        hash: String,
    },

    /// The submission ended without a confirmed outcome.
    ///
    /// The submit path returns it when the confirmation deadline passes, when
    /// the endpoint reports an unexpected transaction status, when a
    /// confirmation poll fails after the send, and when the send itself fails
    /// without a definitive refusal, an HTTP 401 or 403 answer included. A
    /// protected submission also returns it for a refusal or a failure that no
    /// independent endpoint confirms.
    ///
    /// In every case the signed bytes may have reached the network and the
    /// transaction may still apply. The message therefore names the recovery:
    /// settle the transaction by its hash, and never resubmit.
    ///
    /// `tx_hash` holds the hex-encoded transaction hash (public identifier).
    /// Display output redacts to first-8-last-8.
    /// `seconds` holds the submission timeout in seconds.
    #[error(
        "transaction '{redacted}' was not confirmed within {seconds}s; its outcome is unknown: \
         settle it by its transaction hash and do not resubmit",
        redacted = redact_tx_hash_display(tx_hash)
    )]
    TxTimeout {
        /// The hex-encoded transaction hash (public identifier). The variant's Display
        /// impl redacts this to first-8-last-8 automatically; callers reading the field
        /// directly must apply redaction before logging.
        tx_hash: String,
        /// The submission timeout in seconds.
        seconds: u64,
    },

    /// The fee-bump transaction was accepted by the network, but the inner
    /// transaction was rejected.
    ///
    /// Returned when `TransactionResultResult::TxFeeBumpInnerFailed` is
    /// observed in the on-chain result.  The fee-payer's fee was consumed;
    /// the inner transaction did not apply.
    ///
    /// # Field semantics
    ///
    /// - `inner_result_code`: the public enum NAME of the
    ///   `InnerTransactionResultResult` variant (e.g. `"TxBadSeq"`,
    ///   `"TxBadAuth"`).  This is the variant discriminant label only; no
    ///   secret operation-result fields are included.
    /// - `inner_tx_hash_redacted`: the inner transaction hash rendered
    ///   first-8-last-8 for operator diagnostics.
    ///
    /// # Wire code
    ///
    /// `submission.feebump_inner_rejected`
    ///
    /// # Secret-material policy
    ///
    /// Neither field carries secret material.  `inner_result_code` is a
    /// public enum name.  `inner_tx_hash_redacted` is a pre-redacted
    /// public transaction identifier (first-8-last-8).
    ///
    /// Fail-closed typed error surface for fee-bump result checking.
    #[error(
        "fee-bump inner transaction rejected (code={inner_result_code}, inner_hash={inner_tx_hash_redacted})"
    )]
    FeeBumpInnerRejected {
        /// The `InnerTransactionResultResult` variant name (e.g. `"TxBadSeq"`).
        ///
        /// This is a public enum discriminant label only; no secret operation
        /// results or account data are included.
        inner_result_code: String,
        /// The inner transaction hash redacted to first-8-last-8.
        ///
        /// The pre-redacted form is suitable for direct operator-facing output
        /// without additional redaction at the caller.
        inner_tx_hash_redacted: String,
    },

    /// A Soroban auth-entry fingerprint check failed before submission.
    ///
    /// Produced by `stellar_agent_network::simulation_audit::verify_auth_entries_unchanged`
    /// when the set of `SorobanAuthorizationEntry` items in the about-to-be-submitted
    /// envelope differs from the set captured at sign time.
    ///
    /// # Field semantics
    ///
    /// `reason` is an [`AuthMismatchReason`] closed-set enum, structurally
    /// incapable of carrying auth-entry bytes or signatures.  The only
    /// information surfaced is the diagnostic class of the mismatch.
    ///
    /// # Wire code
    ///
    /// `submission.auth_mismatch`
    ///
    /// # Secret-material policy
    ///
    /// This variant carries NO secret material.  `reason` is a public enum
    /// discriminant with a fixed label string (see [`AuthMismatchReason::label`]).
    /// No entry bytes, no signature bytes, no strkeys are included.
    ///
    #[error("auth-entry fingerprint mismatch before submission: reason={reason}")]
    AuthMismatch {
        /// The closed-set reason for the mismatch.
        ///
        /// Carries no secret material; see [`AuthMismatchReason`] type docs.
        reason: AuthMismatchReason,
    },

    /// A durable submission receipt for the same envelope records the
    /// attempt as `Failed`, and the idempotent submit helper returns that
    /// recorded outcome without sending.
    ///
    /// The receipt status alone does not establish that the envelope was
    /// transmitted: a `Failed` receipt records a `FAILED` answer of
    /// `getTransaction`, a checked recovery decision, or an attempt that was
    /// never sent. The outcome is non-retryable and is categorized under
    /// [`ErrorCategory::Submission`] (never [`ErrorCategory::Network`]), so a
    /// cached replay is not mistaken for a transient connectivity failure.
    ///
    /// # Field semantics
    ///
    /// `code` carries the wire code the receipt recorded (for example
    /// `ledger.insufficient_balance` or `submission.not_transmitted`),
    /// preserved for diagnostics. It is a non-secret stable error code.
    #[error("transaction recorded as failed (code={code})")]
    OnChainFailed {
        /// The wire error code the `Failed` receipt recorded.
        code: String,
    },

    /// The durable record of the submission could not be written, so the
    /// transaction was not sent.
    ///
    /// The submission layer records every signed transaction as "submitted,
    /// outcome unknown" before `sendTransaction` is called. When that record
    /// cannot be written the send is refused: an unrecorded submission is one
    /// the wallet cannot reconcile, cap, or audit afterwards.
    ///
    /// # Field semantics
    ///
    /// `detail` is a non-secret diagnostic naming which record failed (for
    /// example `"receipt store"` or `"window reservation"`) and why.
    ///
    /// # Wire code
    ///
    /// `submission.record_unavailable`
    #[error("the submission could not be durably recorded, so nothing was sent: {detail}")]
    RecordUnavailable {
        /// A non-secret diagnostic naming the record that could not be written.
        detail: String,
    },

    /// The submission receipt store could not be read, so the wallet cannot
    /// show that an approval nonce is unspent and sends nothing.
    ///
    /// This check writes no record; it refuses before any signing.
    ///
    /// # Field semantics
    ///
    /// `detail` is a non-secret diagnostic of the read failure.
    ///
    /// # Wire code
    ///
    /// `submission.record_unavailable`
    #[error("the submission receipt store could not be read, so nothing was sent: {detail}")]
    ReceiptStoreUnreadable {
        /// A non-secret diagnostic of the read failure.
        detail: String,
    },

    /// A settlement audit delivery named a decision identifier that the
    /// verified spending-window state does not hold.
    ///
    /// Only an authenticated accounting decision authorizes a settlement
    /// audit event. Receipt contents and copied identifiers establish none, so
    /// delivery refuses before any audit append. The message carries no
    /// rejected value.
    ///
    /// # Wire code
    ///
    /// `submission.settlement_unverifiable`
    #[error("Authenticated settlement evidence is unavailable.")]
    SettlementUnverifiable,

    /// The hash the endpoint returned for the accepted transaction differs
    /// from the hash computed locally from the envelope.
    ///
    /// The wallet computes `SHA-256(network_id ‖ tagged transaction)` from the
    /// decoded envelope before the send and uses it for polling, recording and
    /// reconciliation. A different hash from the endpoint means the endpoint
    /// is not describing the transaction that was sent; the receipt stays
    /// keyed on the local hash and stays pending.
    ///
    /// # Field semantics
    ///
    /// Both fields hold hex transaction hashes (public identifiers). Display
    /// output redacts both to first-8-last-8; the fields hold the full values
    /// for callers that surface them as structured data.
    ///
    /// # Wire code
    ///
    /// `submission.hash_mismatch`
    #[error(
        "the endpoint reported transaction hash '{server_redacted}' for a transaction whose local hash is '{local_redacted}'",
        local_redacted = redact_tx_hash_display(local),
        server_redacted = redact_tx_hash_display(server)
    )]
    HashMismatch {
        /// The hex-encoded transaction hash computed locally from the envelope.
        /// The variant's Display impl redacts this to first-8-last-8; callers
        /// reading the field directly must apply redaction before logging.
        local: String,
        /// The hex-encoded transaction hash the endpoint returned. The
        /// variant's Display impl redacts this to first-8-last-8; callers
        /// reading the field directly must apply redaction before logging.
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

    /// The spending window cannot hold another operation record, or an
    /// attempt's envelope exceeds its allowance.
    ///
    /// `detail` names the exceeded limit: `envelope_size`, `file_size`,
    /// `intent_size`, `record_size` or `waiting_operations`.
    ///
    /// # Wire code
    ///
    /// `"operation.capacity"`.
    #[error(
        "the operation exceeds the spending window's capacity ({detail}); nothing was recorded"
    )]
    OperationCapacity {
        /// The fixed name of the exceeded limit.
        detail: &'static str,
    },

    /// The operation already has an attempt in progress.
    ///
    /// # Wire code
    ///
    /// `"operation.attempt_open"`.
    #[error("the operation already has an attempt in progress; wait for its outcome")]
    OperationAttemptOpen,

    /// The operation has used every attempt it may make.
    ///
    /// # Wire code
    ///
    /// `"operation.attempt_limit"`.
    #[error("the operation has used all of its attempts; start a new operation")]
    OperationAttemptLimit,

    /// The recovery evidence of an unknown outcome does not decide it yet.
    ///
    /// `detail` is the fixed diagnostic class, such as `missing_field`.
    ///
    /// # Wire code
    ///
    /// `"recovery.evidence_pending"`.
    #[error("the outcome stays unknown: the recovery evidence is pending ({detail})")]
    RecoveryEvidencePending {
        /// The fixed diagnostic class.
        detail: &'static str,
    },

    /// The two recovery endpoints give differing or invalid deciding answers.
    ///
    /// `detail` is the fixed diagnostic class, such as `status_result_mismatch`.
    ///
    /// # Wire code
    ///
    /// `"recovery.endpoint_disagreement"`.
    #[error("the outcome stays unknown: the recovery endpoints disagree ({detail})")]
    RecoveryEndpointDisagreement {
        /// The fixed diagnostic class.
        detail: &'static str,
    },

    /// A successor attempt lacks the committed non-inclusion proof or the
    /// projection of its predecessor's decision.
    ///
    /// # Wire code
    ///
    /// `"recovery.retry_refused"`.
    #[error(
        "the operation may not retry: its last attempt has no committed and projected \
         non-inclusion proof"
    )]
    RecoveryRetryRefused,
}

impl SubmissionError {
    /// Returns the stable wire-format subcode for this submission error.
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
            // Operation taxonomy codes on submission-class variants: the code
            // names the operation store that refuses the attempt.
            Self::OperationCapacity { .. } => "operation.capacity",
            Self::OperationAttemptOpen => "operation.attempt_open",
            Self::OperationAttemptLimit => "operation.attempt_limit",
            // Recovery taxonomy codes name the two-endpoint outcome recovery.
            Self::RecoveryEvidencePending { .. } => "recovery.evidence_pending",
            Self::RecoveryEndpointDisagreement { .. } => "recovery.endpoint_disagreement",
            Self::RecoveryRetryRefused => "recovery.retry_refused",
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Internal errors
// ──────────────────────────────────────────────────────────────────────────────

/// Errors representing internal invariant violations.
///
/// If a caller encounters one of these, it indicates a bug in this library.
/// Please file an issue with the full error message.
///
/// # Secret-material policy
///
/// `detail` fields hold non-secret diagnostic strings.  Callers must not
/// construct these variants with secret material in the detail string.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InternalError {
    /// An internal invariant was violated.
    ///
    /// `detail` holds a non-secret description of the violated invariant.
    /// If you see this, it is a bug.
    #[error("internal invariant violated: {detail}")]
    InvariantViolated {
        /// A non-secret description of the violated invariant.
        detail: String,
    },

    /// The system reached a state that should be unreachable by design.
    ///
    /// `detail` holds a non-secret description of the unexpected state.
    #[error("unexpected internal state: {detail}")]
    UnexpectedState {
        /// A non-secret description of the unexpected state.
        detail: String,
    },

    /// Serialisation of an envelope or other typed output via `serde_json`
    /// failed.
    ///
    /// Preserves the underlying [`serde_json::Error`] via the error source
    /// chain so callers walking [`std::error::Error::source`] can recover the
    /// typed cause.
    ///
    /// Wire code: `internal.serialisation_failed`.
    #[error("JSON serialisation failed")]
    SerialisationFailed {
        /// The underlying JSON serialisation error. Accessible via
        /// [`std::error::Error::source`].
        #[from]
        source: serde_json::Error,
    },
}

impl InternalError {
    /// Returns the stable wire-format subcode for this internal error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvariantViolated { .. } => "internal.invariant_violated",
            Self::UnexpectedState { .. } => "internal.unexpected_state",
            Self::SerialisationFailed { .. } => "internal.serialisation_failed",
        }
    }
}

/// Error returned by the `DefiAdapter` methods of `stellar-agent-defi`.
///
/// The type is in this crate so that `stellar-agent-smart-account` can convert
/// a failed submission into it without a dependency on the DeFi crates.
///
/// An adapter is the code that connects the wallet to one DeFi protocol, such as
/// a vault or a swap router. Its preview describes the operation for approval and
/// signs nothing. Its submit checks the operation again, signs it for the smart
/// account, and sends it.
///
/// All variants carry non-sensitive strings; secret material (keys, hashes,
/// addresses) must be redacted by the caller before constructing this error
/// per the redaction rules (strkeys to first-5-last-5, WASM hashes to
/// first-8 hex).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DefiAdapterError {
    /// The adapter retains the smart account's signed request across protocol mappings.
    #[error("{}. {}", .0, signed_retry(.1.ledger))]
    AfterSignedRequest(Box<Self>, SignedRequest),
    /// The supplied arguments are invalid or malformed.
    #[error("invalid adapter arguments: {reason}")]
    InvalidArguments {
        /// Non-sensitive reason string.
        reason: String,
    },
    /// A network or RPC error occurred during preview or submit.
    #[error("adapter network error: {reason}")]
    Network {
        /// Non-sensitive reason string; URLs must be redacted to authority-only.
        reason: String,
    },
    /// The contract-pin verification failed, and nothing was signed.
    ///
    /// This verification compares the WASM hash of the deployed contract with the
    /// hash that the wallet expects.
    #[error("adapter pin verification failed: {reason}")]
    PinFailed {
        /// Non-sensitive reason string; hashes and addresses must be redacted
        /// (first-8 hex and first-5-last-5 respectively).
        reason: String,
    },
    /// The submission was sent and its outcome is not known, or it was refused
    /// before the send because the wallet could not record it.
    ///
    /// The caller reconciles `tx_hash` against the
    /// chain and reports `wire_code` unchanged, so an agent reads the same
    /// `submission.*` vocabulary a classic verb would give it. A classic verb is a
    /// wallet command that sends a classic Stellar operation, such as a payment.
    #[error("{message}")]
    SubmissionUnresolved {
        /// The stable `submission.*` wire code for this condition.
        wire_code: &'static str,
        /// Redacted operator-facing message from the submission layer.
        message: String,
        /// Full transaction hash to reconcile against, when one exists.
        tx_hash: Option<String>,
        /// Full envelope hash naming the submission record, when one exists.
        envelope_hash: Option<String>,
        /// The submission timeout in seconds, on the one condition that has
        /// one: a confirmation that did not arrive in time.
        timeout_seconds: Option<u64>,
    },
    /// Operator policy refused the operation.
    ///
    /// Distinct from [`Self::Network`] and [`Self::SubmissionUnresolved`]: the
    /// refusal is a policy decision. The surface
    /// reports the criterion's own `policy.deny.*` code so an agent reads a
    /// refused cap as a refused cap.
    #[error("this operation was denied by operator policy ({})", reason.wire_code())]
    PolicyDenied {
        /// The typed denial, as the governing criterion produced it.
        reason: Box<crate::policy::DenyReason>,
    },
    /// The signing or binding path refuses without sending a transaction.
    ///
    /// The surface preserves its stable `wire_code`. An authorization signature
    /// can already exist, so an exposed intent keeps its charge. An exposed intent
    /// is an admitted signing request whose signatures may already be usable
    /// outside the wallet, so its amount still counts against the policy limits.
    #[error("{message}")]
    SigningRefusal {
        /// The stable wire code of the refusal.
        wire_code: &'static str,
        /// Operator-facing message; it carries no endpoint input.
        message: String,
    },
    /// A write declared for mainnet, aimed at a mainnet-pattern endpoint, or
    /// sent to an endpoint that reports the mainnet passphrase was refused. No
    /// transaction was sent. The adapters refuse the first two cases before they
    /// send a request or call the signer.
    ///
    /// Distinct from [`Self::Network`]: the refusal is structural, not a
    /// failure. The surface reports `network.mainnet_write_forbidden`, the one
    /// code every mainnet refusal carries.
    #[error("this mainnet write is structurally refused")]
    MainnetWriteForbidden,
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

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
                ValidationError::AuditLogUnusable {
                    profile: "default".to_owned(),
                    detail: "audit.writer_locked: the lock is held".to_owned(),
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
                "raise classic_max_fee_per_op_stroops in the profile file and in a newly signed \
                 policy",
            ),
            (
                FeeBound::ApprovedRequest,
                "the 400 stroops of the approved request",
                "prepare the request again and approve it",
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

    /// Details that are not an object stay beside the identifiers of a signed
    /// request, and a request without identifiers changes nothing.
    #[test]
    fn signed_request_details_keep_a_value_that_is_no_object() {
        use serde_json::json;
        let request = SignedRequest {
            ledger: Some(7),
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
                 for a protected profile add \"{asset}\" = \"1\" under cross_check_thresholds in \
                 the [protections] or [mainnet] table of the policy and sign the policy again; \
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
                 SIGNER_SEED`",
            ),
            (
                "placeholder",
                "profile `ops` has no enrolled signer identity; run `stellar-agent profile \
                 enroll-signer --profile ops --secret-env SIGNER_SEED` first",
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
                    "stellar-agent profile bind-signer --profile ops --owner-secret-env OWNER_SEED"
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
    /// as the gate's own refusal on the envelope.
    #[test]
    fn wallet_error_policy_denied_code_is_the_reasons_wire_code() {
        use crate::policy::DenyReason;

        let reasons = [
            DenyReason::RateLimitExceeded {
                window: "1m".to_owned(),
                max_calls: 5,
                calls_in_window: 5,
            },
            DenyReason::PerPeriodCapExceeded {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 100,
                attempted_stroops: 40,
                period_used_stroops: 70,
            },
            DenyReason::NoMatchingRule,
        ];
        for reason in reasons {
            let expected = reason.wire_code();
            let err = WalletError::PolicyDenied {
                reason: Box::new(reason),
            };
            assert_eq!(err.code(), expected, "{err}");
            assert_eq!(err.category(), ErrorCategory::Policy);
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
        let revoked = WalletError::Approval(ApprovalFailure::Revoked {
            detail: "this approval has been revoked".to_owned(),
        });
        let envelope = serde_json::to_value(crate::envelope::Envelope::<()>::err(&revoked))
            .expect("error envelope");
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"]["code"], "approval.revoked");
        assert_eq!(
            envelope["error"]["message"],
            "this approval has been revoked"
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
                "Protected consent is canceled; no approval is recorded.",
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
            let lower = text.to_ascii_lowercase();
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
                .ends_with("stay refused until the marker file is repaired or removed"),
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
