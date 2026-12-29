//! The errors of the MPP crate.

use stellar_agent_core::error::{NetworkError, RPC_CREDENTIAL_REFUSED};
use thiserror::Error;

/// The reason of an MPP refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MppErrorCode {
    /// An input is larger than its limit.
    InputTooLarge,
    /// An input file or stream could not be read.
    InputUnreadable,
    /// A challenge is malformed, or has no expiry or one too far ahead.
    ChallengeInvalid,
    /// More than one supported challenge is left, and the caller must select one.
    ChallengeAmbiguous,
    /// The challenge has expired or expires too soon, or the store may have lost
    /// the record of its use.
    ChallengeExpired,
    /// The request context is not valid, or the challenge is for another body.
    ChallengeMismatch,
    /// No challenge matches, and at least one does not specify Stellar.
    UnsupportedMethod,
    /// No challenge matches. All specify Stellar, and at least one does not specify
    /// a charge.
    UnsupportedIntent,
    /// The charge needs a version or mode that the wallet does not support.
    UnsupportedMode,
    /// The network is not Stellar testnet.
    NetworkForbidden,
    /// The operator must approve first. The crate itself never returns it.
    ApprovalRequired,
    /// The approval is missing, expired or for other terms.
    ApprovalInvalid,
    /// The terms of an approval entry contradict each other. An approval surface
    /// reports it; a commit returns [`Self::ApprovalInvalid`] instead.
    EntryInconsistent,
    /// The store has no authorization with this identifier.
    AuthorizationNotFound,
    /// The state of the authorization does not allow the step, for example because
    /// it was used before or never signed.
    AuthorizationReplayed,
    /// The outcome is unknown and a retry is not safe. The crate itself never
    /// returns it.
    AuthorizationIndeterminate,
    /// The stored state, its key or its counters cannot be used.
    StateUnavailable,
    /// A simulation failed or its answer broke a check.
    SimulationFailed,
    /// Signing failed, or the signer is not the payer.
    SigningFailed,
    /// The credential is larger than its limit.
    CredentialTooLarge,
    /// A receipt is malformed.
    ReceiptInvalid,
    /// A receipt or a ledger outcome contradicts the stored authorization.
    ReceiptConflict,
    /// The transaction hash has the wrong length or alphabet.
    TransactionHashInvalid,
    /// The ledger did not confirm the transaction as this charge.
    ReconciliationUnavailable,
}

impl MppErrorCode {
    /// Returns the stable wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputTooLarge => "mpp.input_too_large",
            Self::InputUnreadable => "mpp.input_unreadable",
            Self::ChallengeInvalid => "mpp.challenge_invalid",
            Self::ChallengeAmbiguous => "mpp.challenge_ambiguous",
            Self::ChallengeExpired => "mpp.challenge_expired",
            Self::ChallengeMismatch => "mpp.challenge_mismatch",
            Self::UnsupportedMethod => "mpp.unsupported_method",
            Self::UnsupportedIntent => "mpp.unsupported_intent",
            Self::UnsupportedMode => "mpp.unsupported_mode",
            Self::NetworkForbidden => "mpp.network_forbidden",
            Self::ApprovalRequired => "mpp.approval_required",
            Self::ApprovalInvalid => "mpp.approval_invalid",
            Self::EntryInconsistent => "approval.entry_inconsistent",
            Self::AuthorizationNotFound => "mpp.authorization_not_found",
            Self::AuthorizationReplayed => "mpp.authorization_replayed",
            Self::AuthorizationIndeterminate => "mpp.authorization_indeterminate",
            Self::StateUnavailable => "mpp.state_unavailable",
            Self::SimulationFailed => "mpp.simulation_failed",
            Self::SigningFailed => "mpp.signing_failed",
            Self::CredentialTooLarge => "mpp.credential_too_large",
            Self::ReceiptInvalid => "mpp.receipt_invalid",
            Self::ReceiptConflict => "mpp.receipt_conflict",
            Self::TransactionHashInvalid => "mpp.transaction_hash_invalid",
            Self::ReconciliationUnavailable => "mpp.reconciliation_unavailable",
        }
    }
}

/// An MPP refusal with a fixed text, so that no input reaches a log.
#[derive(Debug, Error)]
#[error("{code}: {}", self.message())]
pub struct MppError {
    code: &'static str,
    message: &'static str,
    pub(crate) request: Option<stellar_agent_core::error::SignedRequest>,
}

impl MppError {
    /// Creates an error that no signed request came before.
    #[must_use]
    pub const fn new(code: MppErrorCode, message: &'static str) -> Self {
        Self {
            code: code.as_str(),
            message,
            request: None,
        }
    }

    /// The error of a failed RPC read. A credential that the endpoint refused
    /// keeps the code of `error`, and every other failure gives `otherwise`.
    ///
    /// The message leaves out the endpoint, because MPP errors name no URL.
    pub(crate) fn from_read(error: &NetworkError, otherwise: fn() -> Self) -> Self {
        match error {
            NetworkError::RpcCredentialRejected { .. } => Self {
                code: error.code(),
                message: RPC_CREDENTIAL_REFUSED,
                request: None,
            },
            _ => otherwise(),
        }
    }

    /// Returns the stable wire code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the text of the error.
    ///
    /// When the signed entry may have left the wallet, the text also says what to
    /// check before a retry.
    #[must_use]
    pub fn message(&self) -> String {
        match &self.request {
            Some(request) => format!(
                "{}. {}",
                self.message,
                stellar_agent_core::error::signed_retry(request.ledger)
            ),
            None => self.message.to_owned(),
        }
    }

    /// Returns the answer for the CLI and MCP. It names the signed request that came
    /// before the error, if there was one.
    #[must_use]
    pub fn envelope(&self) -> stellar_agent_core::Envelope<()> {
        let envelope = stellar_agent_core::Envelope::err_raw(self.code, self.message);
        envelope.after_signed_request(self.request.as_ref())
    }

    /// The refusal of an input that is longer than its limit.
    #[must_use]
    pub const fn input_too_large() -> Self {
        Self::new(
            MppErrorCode::InputTooLarge,
            "MPP input exceeds the size limit",
        )
    }

    /// The refusal of an input file or stream that cannot be read. It names no
    /// path.
    #[must_use]
    pub const fn input_unreadable() -> Self {
        Self::new(
            MppErrorCode::InputUnreadable,
            "MPP input is missing, a link, no regular file, or unreadable",
        )
    }

    /// The refusal for an identifier without an authorization.
    ///
    /// It is the same when the store is absent, empty or lacks the identifier, so
    /// the answer does not show which of them is true.
    #[must_use]
    pub const fn authorization_not_found() -> Self {
        Self::new(
            MppErrorCode::AuthorizationNotFound,
            "this profile has no MPP authorization with this ID; check the profile, and use the ID \
             from the answer that prepared the payment. The payment may have been made all the same, \
             so do not pay again before you know",
        )
    }

    /// The refusal for a malformed transaction hash.
    #[must_use]
    pub const fn transaction_hash_invalid() -> Self {
        Self::new(
            MppErrorCode::TransactionHashInvalid,
            stellar_agent_core::hex::TRANSACTION_HASH_INVALID,
        )
    }

    /// The refusal for a failure of the state that has no text of its own.
    #[must_use]
    pub const fn state_unavailable() -> Self {
        Self::new(
            MppErrorCode::StateUnavailable,
            "MPP authorization state is unavailable",
        )
    }

    /// The refusal when another process holds the lock of the MPP state or of the
    /// approval store. A later try can succeed.
    #[must_use]
    pub const fn state_locked() -> Self {
        Self::new(
            MppErrorCode::StateUnavailable,
            "The MPP state or the approval store is locked",
        )
    }

    /// The refusal for a network other than Stellar testnet.
    #[must_use]
    pub const fn network_forbidden() -> Self {
        Self::new(
            MppErrorCode::NetworkForbidden,
            "MPP charge is enabled only on Stellar testnet",
        )
    }

    /// The refusal for an approval. It does not tell which check failed.
    #[must_use]
    pub const fn approval_invalid() -> Self {
        Self::new(
            MppErrorCode::ApprovalInvalid,
            "MPP approval is missing, invalid, or expired",
        )
    }

    /// The refusal when the payer's key does not sign.
    #[must_use]
    pub const fn signing_failed() -> Self {
        Self::new(
            MppErrorCode::SigningFailed,
            "sponsored authorization signing failed",
        )
    }
}

/// The refusal of a step that the state of the authorization no longer allows.
pub(crate) const fn replay_error() -> MppError {
    MppError::new(
        MppErrorCode::AuthorizationReplayed,
        "MPP authorization has already been consumed",
    )
}

/// The refusal of a ledger result for a charge that has no signature of this
/// wallet, so no transaction can have settled it.
pub(crate) const fn never_signed_error() -> MppError {
    MppError::new(
        MppErrorCode::AuthorizationReplayed,
        "this MPP charge was never signed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_code_has_a_stable_wire_name() {
        let cases = [
            (MppErrorCode::InputTooLarge, "mpp.input_too_large"),
            (MppErrorCode::InputUnreadable, "mpp.input_unreadable"),
            (MppErrorCode::ChallengeInvalid, "mpp.challenge_invalid"),
            (MppErrorCode::ChallengeAmbiguous, "mpp.challenge_ambiguous"),
            (MppErrorCode::ChallengeExpired, "mpp.challenge_expired"),
            (MppErrorCode::ChallengeMismatch, "mpp.challenge_mismatch"),
            (MppErrorCode::UnsupportedMethod, "mpp.unsupported_method"),
            (MppErrorCode::UnsupportedIntent, "mpp.unsupported_intent"),
            (MppErrorCode::UnsupportedMode, "mpp.unsupported_mode"),
            (MppErrorCode::NetworkForbidden, "mpp.network_forbidden"),
            (MppErrorCode::ApprovalRequired, "mpp.approval_required"),
            (MppErrorCode::ApprovalInvalid, "mpp.approval_invalid"),
            (
                MppErrorCode::EntryInconsistent,
                "approval.entry_inconsistent",
            ),
            (
                MppErrorCode::AuthorizationNotFound,
                "mpp.authorization_not_found",
            ),
            (
                MppErrorCode::AuthorizationReplayed,
                "mpp.authorization_replayed",
            ),
            (
                MppErrorCode::AuthorizationIndeterminate,
                "mpp.authorization_indeterminate",
            ),
            (MppErrorCode::StateUnavailable, "mpp.state_unavailable"),
            (MppErrorCode::SimulationFailed, "mpp.simulation_failed"),
            (MppErrorCode::SigningFailed, "mpp.signing_failed"),
            (MppErrorCode::CredentialTooLarge, "mpp.credential_too_large"),
            (MppErrorCode::ReceiptInvalid, "mpp.receipt_invalid"),
            (MppErrorCode::ReceiptConflict, "mpp.receipt_conflict"),
            (
                MppErrorCode::TransactionHashInvalid,
                "mpp.transaction_hash_invalid",
            ),
            (
                MppErrorCode::ReconciliationUnavailable,
                "mpp.reconciliation_unavailable",
            ),
        ];
        for (code, expected) in cases {
            assert_eq!(code.as_str(), expected);
        }
        let error = MppError::new(MppErrorCode::SigningFailed, "redacted");
        assert_eq!(error.code(), "mpp.signing_failed");
        assert_eq!(error.message(), "redacted");
        assert_eq!(error.to_string(), "mpp.signing_failed: redacted");
    }

    /// The shared constructor is the single source of the identifier-lookup
    /// refusal: every surface returns these exact bytes, so a caller cannot
    /// tell a store that lacks the identifier from a profile that has no
    /// store yet.
    #[test]
    fn the_not_found_constructor_carries_the_authorization_not_found_code() {
        let error = MppError::authorization_not_found();
        assert_eq!(error.code(), MppErrorCode::AuthorizationNotFound.as_str());
        assert_eq!(error.code(), "mpp.authorization_not_found");
        assert_eq!(
            error.message(),
            "this profile has no MPP authorization with this ID; check the profile, and use the ID \
             from the answer that prepared the payment. The payment may have been made all the same, \
             so do not pay again before you know"
        );
    }

    /// The shared constructors return the exact wire codes and messages that
    /// every MPP adapter and store surface shares.
    #[test]
    fn shared_error_constructors_carry_their_wire_codes_and_messages() {
        let cases = [
            (
                MppError::input_too_large(),
                "mpp.input_too_large",
                "MPP input exceeds the size limit",
            ),
            (
                MppError::input_unreadable(),
                "mpp.input_unreadable",
                "MPP input is missing, a link, no regular file, or unreadable",
            ),
            (
                MppError::state_unavailable(),
                "mpp.state_unavailable",
                "MPP authorization state is unavailable",
            ),
            (
                MppError::state_locked(),
                "mpp.state_unavailable",
                "The MPP state or the approval store is locked",
            ),
            (
                MppError::network_forbidden(),
                "mpp.network_forbidden",
                "MPP charge is enabled only on Stellar testnet",
            ),
            (
                MppError::approval_invalid(),
                "mpp.approval_invalid",
                "MPP approval is missing, invalid, or expired",
            ),
            (
                MppError::signing_failed(),
                "mpp.signing_failed",
                "sponsored authorization signing failed",
            ),
        ];
        for (error, code, message) in cases {
            assert_eq!(error.code(), code);
            assert_eq!(error.message(), message);
        }
    }
}
