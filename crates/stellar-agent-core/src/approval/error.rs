//! `ApprovalError` taxonomy for the wallet-owned approval spine.
//!
//! All error variants redact secret material.  The `attestation_blob_b64`
//! field MUST NOT appear in any error message.  `approval_nonce` values are
//! redacted to first-5-last-5 characters when the nonce length exceeds 10
//! characters.

/// Errors produced by the wallet-owned approval spine.
///
/// `#[non_exhaustive]` ensures callers cannot exhaustively match all variants
/// without a wildcard arm, permitting future additions without breaking changes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// An I/O error occurred.
    ///
    /// Display exposes only [`std::io::ErrorKind`] so user paths embedded in
    /// platform I/O error strings do not leak through user-facing errors.
    #[error("approval I/O error: {kind:?}")]
    Io {
        /// The I/O error kind, safe to display without path details.
        kind: std::io::ErrorKind,
        /// The original source error, retained for error chaining but not shown in Display.
        #[source]
        source: std::io::Error,
    },

    /// A store file was replaced, but the sync of the file or of its directory
    /// failed, so a crash can still bring the earlier file back.
    ///
    /// The write that fails returns this error. The open pending-approval or
    /// toolset-grant store then answers every later write with it; opening the
    /// store again reads what the disk holds.
    #[error(
        "the store was written but not confirmed; run the command again. A refusal because the change is already there means that it took effect"
    )]
    UnconfirmedWrite {
        /// The sync failure, not shown in Display; `None` for a later write on
        /// a store that an earlier write left unconfirmed.
        #[source]
        source: Option<std::io::Error>,
    },

    /// A TOML parse or serialise error occurred.
    ///
    /// Parse diagnostics name only the position of the error.
    #[error("approval TOML error: {detail}")]
    Toml {
        /// Non-secret diagnostic; parse errors name the position only.
        detail: String,
    },

    /// The approval store or toolset grant store is locked by another handle.
    ///
    /// Only one `PendingApprovalStore` per store file, and one
    /// `ToolsetGrantStore` per grant file, is permitted across all processes.
    /// A `ToolsetGrantReader` also excludes grant writers. The caller should
    /// retry after a short delay or surface `approval.writer_locked` to the user.
    #[error("approval store is locked by another writer (approval.writer_locked)")]
    WriterLocked,

    /// An entry with the same `approval_nonce` already exists in the store.
    ///
    /// The `approval_nonce_redacted` field shows first-5-last-5 characters of
    /// the nonce to aid forensic correlation without leaking the full value.
    #[error("duplicate approval nonce: {approval_nonce_redacted}")]
    DuplicateNonce {
        /// Redacted nonce (first-5-last-5 characters, or the full nonce if
        /// length ≤ 10).
        approval_nonce_redacted: String,
    },

    /// No entry with the given `approval_nonce` was found.
    #[error("approval entry not found")]
    NotFound,

    /// The approval entry has expired.
    ///
    /// Expired entries are distinct from absent entries at this internal layer.
    /// The MCP commit path collapses both to `policy.approval_required`
    /// (indistinguishability invariant).
    #[error("approval entry has expired")]
    Expired,

    /// The operator rejected the retained payment approval.
    #[error("approval was rejected")]
    Rejected,

    /// The retained payment approval was already spent.
    #[error("approval was consumed")]
    Consumed,

    /// A payment recovery binding does not match its stored approval entry.
    ///
    /// Only the payment that uses this binding is refused.
    #[error("the payment recovery binding is inconsistent")]
    RecoveryInconsistent,

    /// The attestation blob has already been set on this entry.
    ///
    /// `record_attestation` is one-shot; calling it again returns this error.
    #[error("attestation already set on this approval entry")]
    AlreadyAttested,

    /// A filesystem permission error occurred.
    ///
    /// Raised when the store directory or file cannot be created with the
    /// required permissions (`0o700` for directory, `0o600` for file).
    #[error("approval permission error: {detail}")]
    Permission {
        /// Non-secret diagnostic detail string.
        detail: String,
    },

    /// The nonce length did not match expectations.
    ///
    /// The approval nonce must be exactly 22 characters (16 bytes encoded as
    /// URL-safe base64 no-pad).
    #[error("invalid approval nonce length: expected {expected} characters, got {actual}")]
    InvalidNonceLength {
        /// Expected length in characters.
        expected: usize,
        /// Actual length in characters.
        actual: usize,
    },

    /// The platform UID derivation failed.
    ///
    /// On Unix, this means both `/proc/self` stat and its `tempfile` fallback
    /// failed on Linux, or the `tempfile` strategy failed on other Unix
    /// targets. The `"0"` silent fallback
    /// is deliberately absent: `0` collides with root's UID and would create a
    /// cross-root-replay vector.
    ///
    /// Callers MUST propagate this error and not fall back to a static string.
    #[error("process UID unavailable for attestation binding: {detail}")]
    ProcessUidUnavailable {
        /// Non-secret diagnostic detail string.
        detail: String,
    },

    /// A store entry failed validation on `PendingApprovalStore::open`.
    ///
    /// Raised when a deserialised `PendingApproval` entry contains a field
    /// that fails the format invariants (nonce not base64url no-pad 22 chars,
    /// process_uid containing non-numeric-or-stub content, etc.).
    #[error("invalid approval store entry: {detail}")]
    InvalidEntry {
        /// Non-secret diagnostic detail string.
        detail: String,
    },

    /// A store method that operates on particular [`super::store::ApprovalKind`]
    /// variants was called on an entry holding another kind.
    ///
    /// `expected` names the kind or kinds the method accepts, and `actual` is the
    /// entry's [`super::store::ApprovalKind::kind_name`].
    #[error(
        "approval kind mismatch: expected {expected}, actual {actual} \
         (approval.wrong_kind)"
    )]
    WrongKind {
        /// The kind or kinds that the called method accepts.
        expected: &'static str,
        /// The kind that the entry actually holds, from
        /// [`super::store::ApprovalKind::kind_name`].
        actual: &'static str,
    },

    /// A field value supplied to a `PendingApproval` constructor or a
    /// validator failed an invariant check.
    ///
    /// `reason` is a non-secret human-readable diagnostic string.
    ///
    /// Raised for:
    /// - Empty or oversized `credential_id` (this wallet accepts 16 to 64 bytes).
    /// - Empty or oversized `rule_ids` (max 8 entries per OZ context-rule limits).
    /// - `smart_account_redacted` that does not match the
    ///   `^C[A-Z2-7]{4}\.\.\.[A-Z2-7]{5}$` first-5-last-5 redaction shape.
    #[error("invalid approval field: {reason}")]
    Invalid {
        /// Non-secret diagnostic detail string.
        reason: String,
    },

    /// The pending approval store has reached its maximum capacity.
    ///
    /// After eligible expiry pruning, retained payloads and recovery bindings
    /// occupy `max` distinct nonces. Consumed tombstones without durable
    /// evidence remain counted even after expiry.
    #[error("pending approval store full: maximum {max} entries reached")]
    PendingStoreFull {
        /// The hard cap enforced by the store.
        max: usize,
    },

    /// An operator-approval credential enrollment named a `credential_id_b64url`
    /// already present in the store.
    ///
    /// `enroll` refuses silent overwrite: replacing an already-enrolled
    /// operator's public key without an explicit prior removal could let a
    /// compromised enrollment path substitute an attacker-controlled key
    /// under a credential ID the operator still recognises.
    #[error("operator-approval credential already enrolled: {credential_id_redacted}")]
    DuplicateCredentialId {
        /// Redacted credential ID (first-5-last-5 characters, or the full
        /// value if length ≤ 10).
        credential_id_redacted: String,
    },

    /// A WebAuthn sign-counter update presented a counter that did not
    /// strictly exceed the stored counter, where at least one of them is
    /// nonzero.
    ///
    /// Per WebAuthn Level 2, a non-advancing counter across two verified
    /// assertions from the same credential is a cloned-authenticator signal:
    /// the presented value is refused and the stored counter is left
    /// unchanged. Only a zero-to-zero pair is exempt; resetting from a
    /// positive stored counter to `0` is refused.
    #[error(
        "sign counter did not advance for {credential_id_redacted}: presented {presented}, \
         stored {stored} (possible cloned authenticator)"
    )]
    SignCounterRegression {
        /// Redacted credential ID (first-5-last-5 characters, or the full
        /// value if length ≤ 10).
        credential_id_redacted: String,
        /// The counter value presented by the verified assertion.
        presented: u32,
        /// The counter value previously stored for this credential.
        stored: u32,
    },

    /// A stored record names a payment destination that
    /// [`super::verify_stored_destination`] does not admit for its record kind,
    /// so this use of it refuses.
    ///
    /// The record stays stored unchanged. [`super::attest::record_error`] maps
    /// this to `approval.entry_inconsistent`.
    #[error(
        "the payment destination of approval record {nonce_redacted} must be a canonical G or M \
         address for a classic payment, a C address for a contract payment"
    )]
    DestinationRefused {
        /// Redacted approval nonce (first-5-last-5 characters, or the full
        /// value if it has at most 10 characters).
        nonce_redacted: String,
    },
}

/// Names a TOML error's line and character column without including input text.
///
/// A missing start or a start outside a character boundary gives the fixed
/// diagnostic `TOML parse error`.
pub(super) fn toml_error_position(body: &str, start: Option<usize>) -> String {
    match crate::profile::toml_diagnostic::toml_error_coordinates(body, start) {
        Some((line, column)) => format!("TOML parse error at line {line}, column {column}"),
        None => "TOML parse error".to_owned(),
    }
}

impl ApprovalError {
    /// Constructs an [`ApprovalError::Io`] from an `io::Error`.
    ///
    /// Takes by value so the error can be used as a `map_err` function pointer.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "taken by value to serve as `map_err(ApprovalError::from_io)` function pointer"
    )]
    pub(super) fn from_io(e: std::io::Error) -> Self {
        let kind = e.kind();
        Self::Io { kind, source: e }
    }

    /// Constructs an [`ApprovalError::Io`] for synthetic I/O-shaped failures.
    pub(super) fn from_io_detail(kind: std::io::ErrorKind, detail: impl Into<String>) -> Self {
        Self::Io {
            kind,
            source: std::io::Error::new(kind, detail.into()),
        }
    }

    /// The clock error that caused this error, when the time could not be read.
    #[must_use]
    pub fn clock_cause(&self) -> Option<&crate::wallet::WalletLifecycleError> {
        let Self::Io { source, .. } = self else {
            return None;
        };
        source.get_ref()?.downcast_ref()
    }

    /// Constructs a [`ApprovalError::DuplicateNonce`] with the nonce redacted.
    ///
    /// Redaction rule: if `nonce.chars().count() > 10` (more than ten Unicode
    /// scalar values), keeps the first 5 and last 5 characters separated by
    /// `"..."`. Otherwise uses the full nonce.
    pub(super) fn duplicate_nonce(nonce: &str) -> Self {
        Self::DuplicateNonce {
            approval_nonce_redacted: redact_nonce(nonce),
        }
    }

    /// Constructs an [`ApprovalError::PendingStoreFull`] with the cap value.
    pub(super) fn pending_store_full(max: usize) -> Self {
        Self::PendingStoreFull { max }
    }

    /// Constructs a [`ApprovalError::DuplicateCredentialId`] with the
    /// credential ID redacted.
    pub(super) fn duplicate_credential_id(credential_id_b64url: &str) -> Self {
        Self::DuplicateCredentialId {
            credential_id_redacted: redact_nonce(credential_id_b64url),
        }
    }

    /// Constructs an [`ApprovalError::DestinationRefused`] with the nonce
    /// redacted.
    pub(super) fn destination_refused(nonce: &str) -> Self {
        Self::DestinationRefused {
            nonce_redacted: redact_nonce(nonce),
        }
    }

    /// Constructs a [`ApprovalError::SignCounterRegression`] with the
    /// credential ID redacted.
    pub(super) fn sign_counter_regression(
        credential_id_b64url: &str,
        presented: u32,
        stored: u32,
    ) -> Self {
        Self::SignCounterRegression {
            credential_id_redacted: redact_nonce(credential_id_b64url),
            presented,
            stored,
        }
    }
}

/// Redacts a nonce for use in error messages.
///
/// Returns first-5-last-5 characters separated by `"..."` if the nonce is
/// longer than 10 characters; otherwise returns the full nonce unchanged.
/// Characters are Unicode scalar values, so any UTF-8 text redacts without
/// splitting a character.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::approval::error::redact_nonce;
///
/// assert_eq!(redact_nonce("abc"), "abc");
/// assert_eq!(redact_nonce("abcdefghijk"), "abcde...ghijk");
/// ```
pub fn redact_nonce(nonce: &str) -> String {
    if nonce.chars().count() > 10 {
        crate::redact_first5_last5(nonce)
    } else {
        nonce.to_owned()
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
    use super::*;

    /// Eleven two-byte characters redact by character, without a panic.
    #[test]
    fn redaction_keeps_utf8_characters_whole() {
        let id = "ééééééééééé";
        assert_eq!(id.len(), 22);
        assert_eq!(redact_nonce(id), "ééééé...ééééé");
        assert_eq!(redact_nonce("éééééééééé"), "éééééééééé");
        let err = ApprovalError::destination_refused(id);
        assert!(err.to_string().contains("ééééé...ééééé"), "{err}");
    }

    #[test]
    fn toml_error_position_names_line_and_character_column() {
        assert_eq!(
            toml_error_position("a\néébc", Some(7)),
            "TOML parse error at line 2, column 4"
        );
        assert_eq!(
            toml_error_position("a = 1\nb = ", Some(10)),
            "TOML parse error at line 2, column 5"
        );
        assert_eq!(
            toml_error_position("", Some(0)),
            "TOML parse error at line 1, column 1"
        );
    }

    #[test]
    fn toml_error_position_without_a_start_names_no_position() {
        assert_eq!(toml_error_position("abc", None), "TOML parse error");
    }

    #[test]
    fn toml_error_position_outside_a_character_boundary_names_no_position() {
        assert_eq!(toml_error_position("aéb", Some(2)), "TOML parse error");
        assert_eq!(toml_error_position("abc", Some(4)), "TOML parse error");
    }

    #[test]
    fn redact_nonce_short_passes_through() {
        assert_eq!(redact_nonce("abc"), "abc");
        assert_eq!(redact_nonce("1234567890"), "1234567890");
    }

    #[test]
    fn redact_nonce_long_redacts() {
        let nonce = "abcdefghijk"; // len 11
        assert_eq!(redact_nonce(nonce), "abcde...ghijk");
    }

    #[test]
    fn redact_nonce_22_chars() {
        let nonce = "AAAAAAAAAAABBBBBBBBBBB"; // typical 22-char nonce
        let redacted = redact_nonce(nonce);
        assert!(redacted.contains("..."));
        assert_eq!(&redacted[..5], "AAAAA");
        assert_eq!(&redacted[redacted.len() - 5..], "BBBBB");
    }

    #[test]
    fn duplicate_nonce_error_redacts() {
        let err = ApprovalError::duplicate_nonce("abcdefghijklmn");
        match err {
            ApprovalError::DuplicateNonce {
                approval_nonce_redacted,
            } => {
                assert!(approval_nonce_redacted.contains("..."));
                assert!(!approval_nonce_redacted.contains("abcdefghijklmn"));
            }
            _ => panic!("expected DuplicateNonce"),
        }
    }

    #[test]
    fn io_error_display_does_not_contain_secret() {
        let err = ApprovalError::from_io(std::io::Error::other("disk full"));
        let msg = err.to_string();
        assert!(msg.contains("Other"));
        // Ensure the word "attestation_blob" never appears
        assert!(!msg.contains("attestation_blob"));
    }

    #[test]
    fn from_io_display_omits_embedded_path() {
        let path = format!(
            "/home/alice/{}/approvals/default.toml",
            stellar_agent_test_support::sandbox::LINUX_WALLET_SUFFIX.trim()
        );
        let path = path.as_str();
        let source = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("open(\"{path}\"): permission denied"),
        );

        let err = ApprovalError::from_io(source);
        let msg = err.to_string();

        assert!(msg.contains("PermissionDenied"));
        assert!(
            !msg.contains(path),
            "ApprovalError::Io display must not leak user paths"
        );
        assert!(
            !msg.contains("/home/alice"),
            "ApprovalError::Io display must not leak user home directories"
        );
    }

    #[test]
    fn writer_locked_display() {
        let err = ApprovalError::WriterLocked;
        assert_eq!(
            err.to_string(),
            "approval store is locked by another writer (approval.writer_locked)"
        );
    }

    #[test]
    fn wrong_kind_display() {
        let err = ApprovalError::WrongKind {
            expected: "PaymentSimulated",
            actual: "SignWithPasskey",
        };
        assert_eq!(
            err.to_string(),
            "approval kind mismatch: expected PaymentSimulated, actual SignWithPasskey \
             (approval.wrong_kind)"
        );
    }

    #[test]
    fn not_found_display() {
        let err = ApprovalError::NotFound;
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn expired_display() {
        let err = ApprovalError::Expired;
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn already_attested_display() {
        let err = ApprovalError::AlreadyAttested;
        assert!(err.to_string().contains("already"));
    }

    #[test]
    fn invalid_nonce_length_display() {
        let err = ApprovalError::InvalidNonceLength {
            expected: 22,
            actual: 10,
        };
        assert!(err.to_string().contains("22"));
        assert!(err.to_string().contains("10"));
    }

    #[test]
    fn pending_store_full_display_contains_max() {
        let err = ApprovalError::pending_store_full(4096);
        let msg = err.to_string();
        assert!(msg.contains("4096"), "display must include the cap: {msg}");
        assert!(
            !msg.contains("secret") && !msg.contains("attestation_blob"),
            "display must not leak secret material: {msg}"
        );
    }

    #[test]
    fn duplicate_credential_id_error_redacts() {
        let err = ApprovalError::duplicate_credential_id("enrolled-operator-credential-id");
        match err {
            ApprovalError::DuplicateCredentialId {
                credential_id_redacted,
            } => {
                assert!(credential_id_redacted.contains("..."));
                assert!(!credential_id_redacted.contains("enrolled-operator-credential-id"));
            }
            _ => panic!("expected DuplicateCredentialId"),
        }
    }

    #[test]
    fn sign_counter_regression_display_contains_values_not_full_id() {
        let err = ApprovalError::sign_counter_regression("enrolled-operator-credential-id", 3, 5);
        let msg = err.to_string();
        assert!(msg.contains('3'), "presented value must appear: {msg}");
        assert!(msg.contains('5'), "stored value must appear: {msg}");
        assert!(
            !msg.contains("enrolled-operator-credential-id"),
            "full credential ID must not appear: {msg}"
        );
    }
}
