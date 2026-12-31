//! The errors of the approval stores and their redaction rule.

/// Display information from a matching payment binding. The inbox cannot grant authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentRejection {
    /// The standard payment stays refused until this Unix millisecond.
    Until(u64),
    /// The operation cannot reopen under the same business id.
    Operation,
}

/// Failures of the approval, toolset grant and operator credential stores.
///
/// An error must never carry an attestation blob. A nonce or a credential ID
/// appears only in the form of [`redact_nonce`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// A file operation failed.
    ///
    /// The message shows only the kind, because the text of the source can hold
    /// a path of the user.
    #[error("approval I/O error: {kind:?}")]
    Io {
        /// The kind that the message shows.
        kind: std::io::ErrorKind,
        /// The original error. Its text must not reach a user or a log unredacted.
        #[source]
        source: std::io::Error,
    },

    /// A store file was replaced, but a sync failed afterwards, so a crash can
    /// still bring the earlier file back.
    ///
    /// An open pending-approval or toolset-grant store then answers every later
    /// write with this error. Opening the store again reads what the disk holds.
    #[error(
        "the store was written but not confirmed; run the command again. A refusal because the change is already there means that it took effect"
    )]
    UnconfirmedWrite {
        /// The sync failure, not shown in Display. `None` for a later write on a
        /// store that an earlier write left unconfirmed.
        #[source]
        source: Option<std::io::Error>,
    },

    /// A store file is not valid TOML, or a store cannot be serialized.
    #[error("approval TOML error: {detail}")]
    Toml {
        /// The position of a parse error, never the text there, or the message of a
        /// failed serialization.
        detail: String,
    },

    /// Another handle, in this or another process, holds the store's lock.
    ///
    /// The caller retries after a short delay, or reports the store as busy.
    #[error("approval store is locked by another writer (approval.writer_locked)")]
    WriterLocked,

    /// The store already holds an entry with this nonce.
    #[error("duplicate approval ID: {approval_nonce_redacted}")]
    DuplicateNonce {
        /// The nonce, redacted by [`redact_nonce`].
        approval_nonce_redacted: String,
    },

    /// The store holds no entry with this nonce or credential ID.
    #[error("approval entry not found")]
    NotFound,

    /// The approval entry has expired.
    ///
    /// An MCP commit must answer this and [`Self::NotFound`] with the same code,
    /// `policy.approval_required`, so an agent cannot learn which nonces exist.
    #[error("approval entry has expired")]
    Expired,

    /// The operator rejected the retained payment approval.
    #[error("approval was rejected")]
    Rejected(Option<PaymentRejection>),

    /// The retained payment approval was already spent.
    #[error("approval was consumed")]
    Consumed,

    /// A payment recovery binding does not match its stored approval entry.
    ///
    /// Only the payment that uses this binding is refused.
    #[error("the payment recovery binding is inconsistent")]
    RecoveryInconsistent,

    /// The entry already holds an attestation or a passkey response.
    ///
    /// The first one stays, so a later one cannot replace a given consent.
    #[error("attestation already set on this approval entry")]
    AlreadyAttested,

    /// A store path cannot get its owner-only permissions.
    ///
    /// No store of this crate returns this variant: a permission failure is
    /// [`Self::Io`].
    #[error("approval permission error: {detail}")]
    Permission {
        /// A diagnostic without secrets.
        detail: String,
    },

    /// A nonce does not have the length of an approval nonce.
    ///
    /// No store of this crate returns this variant: a stored nonce with a wrong
    /// length is [`Self::Toml`].
    #[error("invalid approval ID length: expected {expected} characters, got {actual}")]
    InvalidNonceLength {
        /// The required length in characters.
        expected: usize,
        /// The length found, in characters.
        actual: usize,
    },

    /// The operating system did not give the identity of the current user.
    ///
    /// The caller must refuse and not use a fixed value instead. An attestation
    /// bound to a fixed value would be valid for another local user, and `0`
    /// names root.
    #[error("process UID unavailable for attestation binding: {detail}")]
    ProcessUidUnavailable {
        /// A diagnostic without secrets.
        detail: String,
    },

    /// An entry or a stored record breaks a rule of its store.
    #[error("invalid approval store entry: {detail}")]
    InvalidEntry {
        /// A diagnostic without secrets.
        detail: String,
    },

    /// A store method was called on an entry of a kind it does not accept.
    #[error(
        "approval kind mismatch: expected {expected}, actual {actual} \
         (approval.wrong_kind)"
    )]
    WrongKind {
        /// The kind or kinds that the method accepts.
        expected: &'static str,
        /// The [`super::store::ApprovalKind::kind_name`] of the entry.
        actual: &'static str,
    },

    /// A value passed to a constructor or a validator breaks its rule.
    #[error("invalid approval field: {reason}")]
    Invalid {
        /// A diagnostic without secrets that names the field and the rule.
        reason: String,
    },

    /// The pending approval store holds its maximum of `max` nonces.
    ///
    /// The store first drops what it may. A consumed entry without durable
    /// evidence of its submission stays and counts, also after its expiry.
    #[error("pending approval store full: maximum {max} entries reached")]
    PendingStoreFull {
        /// The maximum number of nonces.
        max: usize,
    },

    /// An enrolled operator credential already has this credential ID.
    ///
    /// The stored key stays. An enrollment that replaced it could put another
    /// key under an ID that the operator still recognizes.
    #[error("operator-approval credential already enrolled: {credential_id_redacted}")]
    DuplicateCredentialId {
        /// The credential ID, redacted by [`redact_nonce`].
        credential_id_redacted: String,
    },

    /// The sign counter of an assertion does not exceed the stored one.
    ///
    /// WebAuthn treats this as a sign of a cloned authenticator. The stored
    /// counter stays unchanged. Two zeros pass, because an authenticator without
    /// a counter always sends zero.
    #[error(
        "sign counter did not advance for {credential_id_redacted}: presented {presented}, \
         stored {stored} (possible cloned authenticator)"
    )]
    SignCounterRegression {
        /// The credential ID, redacted by [`redact_nonce`].
        credential_id_redacted: String,
        /// The counter of the assertion.
        presented: u32,
        /// The counter in the store.
        stored: u32,
    },

    /// The destination of a stored record is not one that
    /// [`super::verify_stored_destination`] admits for its kind.
    ///
    /// Only this use refuses; the record stays in the store.
    /// [`record_error`](super::attest::record_error) maps it to
    /// `approval.entry_inconsistent`.
    #[error(
        "the payment destination of approval record {nonce_redacted} must be a canonical G or M \
         address for a classic payment, a C address for a contract payment"
    )]
    DestinationRefused {
        /// The nonce of the record, redacted by [`redact_nonce`].
        nonce_redacted: String,
    },
}

/// Names only the position, because the text of a store file can hold an
/// attestation.
pub(super) fn toml_error_position(body: &str, start: Option<usize>) -> String {
    match crate::profile::toml_diagnostic::toml_error_coordinates(body, start) {
        Some((line, column)) => format!("TOML parse error at line {line}, column {column}"),
        None => "TOML parse error".to_owned(),
    }
}

impl ApprovalError {
    #[allow(
        clippy::needless_pass_by_value,
        reason = "taken by value to serve as `map_err(ApprovalError::from_io)` function pointer"
    )]
    pub(super) fn from_io(e: std::io::Error) -> Self {
        let kind = e.kind();
        Self::Io { kind, source: e }
    }

    /// The message shows only `kind`, so `detail` is visible only as the source.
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

    pub(super) fn duplicate_nonce(nonce: &str) -> Self {
        Self::DuplicateNonce {
            approval_nonce_redacted: redact_nonce(nonce),
        }
    }

    pub(super) fn pending_store_full(max: usize) -> Self {
        Self::PendingStoreFull { max }
    }

    pub(super) fn duplicate_credential_id(credential_id_b64url: &str) -> Self {
        Self::DuplicateCredentialId {
            credential_id_redacted: redact_nonce(credential_id_b64url),
        }
    }

    pub(super) fn destination_refused(nonce: &str) -> Self {
        Self::DestinationRefused {
            nonce_redacted: redact_nonce(nonce),
        }
    }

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

/// Shortens a nonce or a credential ID for a message.
///
/// A value of at most 10 characters stays whole, so do not pass a short secret.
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
